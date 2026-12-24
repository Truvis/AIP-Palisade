"""
Palisade check catalog - authoring source.
Generates gen/catalog.json, which build.py embeds into Palisade.ps1.
The JSON inside Palisade.ps1 is the canonical runtime copy; this file is the
authoring convenience used to produce it.

Basis tags follow the reasoning-transparency convention:
  VERIFIED: <primary source>   - value/path/default confirmed against the cited source
  INFERENCE: <basis>            - widely documented (CIS/STIG/MS Security Guide) but not
                                  re-confirmed against a primary source in this build
"""
import json, re, sys, pathlib

# ---------------------------------------------------------------- references
R_ASR = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference'
R_ASRCFG = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure'
R_SMBHARD = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening'
R_SMBSIGN = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing'
R_SMBGUEST = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3'
R_LSA = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection'
R_LOCKOUT = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/account-lockout-policy'
R_CG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/'
R_CGCFG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure'
R_VDB_KB = 'https://support.microsoft.com/help/5020779'
R_VDB = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules'
R_HVCI = 'https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity'
R_BASE25 = 'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231'
R_BASE26 = 'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382'
R_AA23 = 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a'
R_QA = 'https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/'
R_PS2 = 'https://support.microsoft.com/help/5065506'
R_WPAD = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-http-proxy-auth-features'
R_AUDGUID = 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d'
R_AUDCONST = 'https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants'
R_AUDPROC = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation'
R_DEFCOMPAT = 'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility'
R_DEFPASSIVE = 'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode'
R_MPPREF = 'https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference'
R_DEFCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender'
R_CLOUD = 'https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure'
R_BAFS = 'https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus'
R_WINAI = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai'
R_RECALL = 'https://learn.microsoft.com/en-us/windows/client-management/manage-recall'
R_TLS = 'https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-10-11-deprecation-in-windows'
R_TLSBLOG = 'https://techcommunity.microsoft.com/blog/windows-itpro-blog/tls-1-0-and-tls-1-1-soon-to-be-disabled-in-windows/3887947'
R_RC4 = 'https://techcommunity.microsoft.com/blog/askds/what-is-going-on-with-rc4-in-kerberos/4489365'
R_RC4KB = 'https://support.microsoft.com/help/5073381'
R_WIN11REL = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information'
R_NTLM1 = 'https://support.microsoft.com/help/5066470'
R_NTLMSIGN = 'https://support.microsoft.com/en-us/help/5135557'
R_REFSMOUNT = 'https://support.microsoft.com/servicing/os/windows/docs/2026/10/hardening-changes-for-refs-volumes-on-removable-media'
R_CADCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel'
R_REGEDITCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-shellcommandpromptregedittools'
R_ADMX25H2 = 'https://www.microsoft.com/en-us/download/details.aspx?id=108428'
R_PNP = 'https://support.microsoft.com/help/5005652'
R_PNP2 = 'https://support.microsoft.com/help/5005010'
R_MACRO = 'https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked'
R_MDNS = 'https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777'
R_NBNS = 'https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816'
R_NETUSER = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)'
R_ADMINPROT = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection'
R_ADMINPROTBLOG = 'https://techcommunity.microsoft.com/blog/windows-itpro-blog/administrator-protection-on-windows-11/4303482'
R_ACSC = 'https://www.cyber.gov.au/publication/hardening-microsoft-windows-11-workstations'
R_GPSB = 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/958053ae-5397-4f96-977f-b7700ee461ec'
R_UACPROMPT = 'https://learn.microsoft.com/en-us/windows/device-security/security-policy-settings/user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode'
R_LAPS = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview'
R_LAPS_POLICY = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings'
R_26H2 = 'https://support.microsoft.com/kb/5121794'
# Verified with WebFetch on 2026-12-02 (page titles confirmed)
R_PSLOG = 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows'
R_EXCL = 'https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus'
R_AMSI = 'https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal'
R_AIE = 'https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated'
R_EXPLOIT = 'https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference'
R_WINRECVE = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-45585'
R_SYSMONFEAT = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon'
R_SYSMON = 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'
R_FW = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/'
R_BITLOCKER = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/'
R_BLCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-bitlocker'
R_UACSET = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'
R_TLSREG = 'https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings'
R_EDGEPOL = 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/'
# Test-PlEdgeInstalled: the Chromium Edge, which the policies under Policies\Microsoft\Edge are for.
NO_EDGE_TEXT = 'Microsoft Edge is not installed on this PC (Windows 10 LTSC 2019 and the earlier LTSB releases come without it).'
R_DEFCFGCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp'
R_RDSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices'
R_TSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver'
R_RACSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteassistance'
R_RDPTROUBLE = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting'
R_AUDWFP = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection'
R_EXPLOITCUST = 'https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection'
R_LSPCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'
R_REMOVED = 'https://learn.microsoft.com/en-us/windows/whats-new/removed-features'
R_DNSCLIENTCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient'
R_BASE26POST = 'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382'
R_CREDSSPCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credssp'
R_RCG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard'
R_KERBCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos'
R_WSLPOL = 'https://learn.microsoft.com/en-us/windows/wsl/intune'
R_WSLADMX = 'https://github.com/microsoft/WSL/blob/master/intune/WSL.admx'
R_SANDBOXCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox'
R_SYSGUARD = 'https://learn.microsoft.com/en-us/windows/security/hardware-security/system-guard/configure'
R_REMOTESAM = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-access-restrict-clients-allowed-to-make-remote-sam-calls'
R_SMARTSCREENCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen'
R_SMARTSCREENSET = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/available-settings'
R_SMARTSCREEN = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/'
R_SECUREBOOT = 'https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot'
R_CREDSSP = 'https://support.microsoft.com/help/4093492'
R_SBCERT = 'https://support.microsoft.com/help/5062710'
R_SBEXPIRE = 'https://support.microsoft.com/help/5079373'
R_SBKEYS = 'https://support.microsoft.com/help/5068202'
R_DMA = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-dmaguard'
R_LSACSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lsa'
R_HVCIOEM = 'https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement'
R_HVCIAUTO = 'https://techcommunity.microsoft.com/blog/windows-itpro-blog/expanding-memory-integrity-protection-across-windows-devices/4551984'
R_SPEC = 'https://support.microsoft.com/help/4073119'
R_PADDING = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900'
R_KEV = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
R_ARSO = 'https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/winlogon-automatic-restart-sign-on-arso'
R_HIVE = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36934'
R_HIVEKB = 'https://support.microsoft.com/help/5005357'
R_CARMININT = 'https://car.mitre.org/analytics/CAR-2022-03-001'
R_SPOOLRPC = 'https://support.microsoft.com/help/4599464'
R_PRINTCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers'
R_DLLORDER = 'https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order'
R_SUDO = 'https://learn.microsoft.com/en-us/windows/advanced-settings/sudo/'
R_SUDOCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-sudo'
R_WUSET = 'https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings'
R_WSUS = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus'
R_T1490 = 'https://attack.mitre.org/techniques/T1490/'
# Verified with WebFetch/WebSearch on 2026-12-03 (1.3 gap research against CIS Windows 11 and Microsoft docs)
R_APPINST = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller'
R_APPINSTABUSE = 'https://www.microsoft.com/en-us/msrc/blog/2023/12/microsoft-addresses-app-installer-abuse'
R_DOTNETTLS = 'https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls'
R_SMBNTLM = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking'
R_WPP = 'https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode'
R_WPPENT = 'https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode-for-enterprises'
R_PRINTERSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers'
R_RPCCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteprocedurecall'
R_DOMAINCREDS = ('https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/'
                 'security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication')
R_CREDUI = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credui'
R_WINLOGONCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon'
R_PRIVACYCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy'
R_CREDSSPKB = 'https://support.microsoft.com/help/4093492'
R_REMOTESAM = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-restrict-clients-allowed-to-make-remote-sam-calls'
R_NETPROTO = 'https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol'
R_IOTSVC = 'https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services'
R_MSBINTUNE = 'https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings'
R_WSHOFF = 'https://learn.microsoft.com/en-us/previous-versions/tn-archive/ee198684(v=technet.10)'
R_FWPROFILE = 'https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile'
R_BLCOUNTER = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures'
R_BLKEYPROT = 'https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume'
R_VBSDEP = 'https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-timelines-and-next-steps/4148301'
R_CAPREMOVE = 'https://learn.microsoft.com/en-us/powershell/module/dism/remove-windowscapability'
R_WEVTUTIL = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil'

# ---------------------------------------------------------------- helpers
def reg(path, name, rec, type='DWord', def_=None, eff=None, cmp='eq', ok=None,
        absentStatus=None, sensitive=False, readonly=False, effRules=None, defRules=None,
        fn=None, noDefault=False, off=Ellipsis, requireSet=False, recRules=None,
        policy=None, local=None, unsetFn=None, unset=None, anyType=False):
    t = {'kind': 'Registry', 'path': path, 'name': name, 'type': type, 'rec': rec,
         'def': def_, 'eff': eff, 'cmp': cmp}
    if ok is not None: t['ok'] = ok
    if absentStatus: t['absentStatus'] = absentStatus
    if sensitive: t['sensitive'] = True
    if readonly: t['readonly'] = True
    if effRules: t['effRules'] = effRules
    if defRules: t['defRules'] = defRules
    # recRules: the recommended value (rec) and accepted values (ok) where a value means something else on
    # some builds; the first rule whose conditions match wins, otherwise rec and ok apply
    if recRules: t['recRules'] = recRules
    if fn: t['fn'] = fn
    if noDefault: t['noDefault'] = True
    if off is not Ellipsis: t['off'] = off
    # requireSet: an absent value fails whatever the default says (baseline semantics: the policy must be set)
    if requireSet: t['requireSet'] = True
    # A setting Windows reads from a policy value first and from a local value only while the policy is not set has
    # two targets: the local value names the policy value (policy: path, name), the policy value names the local one
    # (local). A policy that meets the recommendation makes the local target pass; the policy value is a target only
    # while it is set, so a wrong one is reported and corrected, and Palisade never adds a policy (validate()).
    # anyType: the program that reads the value takes it under any type, so another one is no warning (Test-PlRegTypeFits)
    if anyType: t['anyType'] = True
    if policy: t['policy'] = {'path': policy[0], 'name': policy[1]}
    if local: t['local'] = {'path': local[0], 'name': local[1]}
    # unsetFn: a function that reads the value from where else Windows keeps the setting while this one is not set
    if unsetFn: t['unsetFn'] = unsetFn
    # unset: the registry value (path, name) that decides while this policy value is not set. Unlike local it is no
    # target: hardening writes the policy, which Windows reads first, and leaves the setting of the program alone.
    # A third item, True: Windows Setup writes that value itself (setup), so one that differs from eff may be the default.
    if unset:
        t['unset'] = {'path': unset[0], 'name': unset[1]}
        if len(unset) > 2: t['unset']['setup'] = bool(unset[2])
    return t

def svc(name, recStart, recStatus=None, okStart=None, okStatus=None, defStart=None,
        absentOk=True, readonly=False):
    t = {'kind': 'Service', 'name': name,
         'rec': {'start': recStart, 'status': recStatus},
         'def': ({'start': defStart, 'status': None} if defStart else None),
         'ok': okStart or [recStart], 'absentOk': absentOk}
    if okStatus: t['okStatus'] = okStatus
    if readonly: t['readonly'] = True
    return t

def mp(name, rec, ok=None, def_=None):
    t = {'kind': 'MpPref', 'name': name, 'rec': rec, 'def': def_, 'cmp': 'in' if ok else 'eq'}
    if ok is not None: t['ok'] = ok
    return t

def asr(guid, rec, ok):
    return {'kind': 'MpAsr', 'id': guid, 'rec': rec, 'def': None, 'eff': 0, 'cmp': 'in', 'ok': ok}

# What "Revert to defaults" writes to the local firewall store. NotConfigured is what the store says for a
# setting nobody has set, and Windows then applies the documented default. Two settings get that default
# written out instead: the log size is a number (the cmdlet takes a UInt64, so there is no NotConfigured to
# write), and the firewall switch itself should never depend on how a missing value is read. Defaults "when
# managing a computer": https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile
FW_DEFAULT = {'Enabled': 'True', 'LogMaxSizeKilobytes': 4096}


def fw(profile, prop, rec, cmp='eq', ok=None):
    t = {'kind': 'FwProfile', 'profile': profile, 'prop': prop, 'rec': rec, 'def': FW_DEFAULT.get(prop, 'NotConfigured'), 'cmp': cmp}
    if ok is not None: t['ok'] = ok
    return t

def smb(side, prop, rec, def_=None, defRules=None):
    t = {'kind': 'Smb', 'side': side, 'prop': prop, 'rec': rec, 'def': def_, 'cmp': 'eq'}
    if defRules: t['defRules'] = defRules
    return t

def netproto(family, prop, rec, def_):
    return {'kind': 'NetProto', 'family': family, 'prop': prop, 'rec': rec, 'def': def_, 'cmp': 'eq'}

def feat(name, rec='Disabled', ok=None, absentOk=True):
    return {'kind': 'Feature', 'name': name, 'rec': rec, 'def': None,
            'ok': ok or ['Disabled', 'DisabledWithPayloadRemoved'], 'absentOk': absentOk}

def aud(guid, sub, rec):
    return {'kind': 'Audit', 'guid': guid, 'sub': sub, 'rec': rec, 'def': None, 'cmp': 'bits'}

def sp(key, rec, cmp='eq', ok=None, def_=None):
    t = {'kind': 'SecPol', 'key': key, 'rec': rec, 'def': def_, 'cmp': cmp}
    if ok is not None: t['ok'] = ok
    return t

# 1.35.0 (R-537): the policy "Specify the maximum log file size" (MaxSize in KB under SOFTWARE\Policies\Microsoft\Windows\
# EventLog\<log>) wins over the size set here: "if you do not configure this policy setting, the maximum size will be set
# to the locally configured value" (EventLog.adml). Tried on Windows 11 26H2 with the Setup log: neither writing the value nor
# gpupdate /force changes what the running service reports, so it reads it when it starts. Get-PlLogSizePolicy
# (src/30_providers.ps1) therefore warns about a policy below the recommendation, whatever the log reports now.
def evl(log, rec):
    return {'kind': 'EventLog', 'log': log, 'rec': rec, 'def': None, 'cmp': 'ge'}

def evle(log, rec=True, def_=False):
    # prop Enabled: whether the log records events at all (wevtutil sl <log> /e:true|false), not its size
    return {'kind': 'EventLog', 'log': log, 'prop': 'Enabled', 'rec': rec, 'def': def_, 'cmp': 'eq'}

def lu(rid, rec, def_=False):
    return {'kind': 'LocalUser', 'rid': rid, 'rec': rec, 'def': def_, 'cmp': 'eq'}

def appx(name, rec='Absent'):
    # 'Present' is the Windows default, but Palisade cannot reinstall a package, so Default mode is disabled.
    return {'kind': 'Appx', 'name': name, 'rec': rec, 'def': 'Present', 'cmp': 'eq', 'reversible': False, 'noDefault': True}

CHECKS = []
def chk(id, cat, title, sev, attack, risk, rec_text, def_text, impact, impact_note, profiles,
        targets=None, eval_=None, targetsFn=None, toggle=None, reboot=False, admin=False,
        applies=None, basis='INFERENCE', refs=None, stage=None, runtimeFn=None,
        dynAllow=None, info=False, data=None, runtimeDefault=False, vmNote=None):
    c = {'id': id, 'cat': cat, 'title': title, 'sev': sev, 'attack': attack, 'risk': risk,
         'recText': rec_text, 'defText': def_text, 'impact': impact, 'impactNote': impact_note,
         'profiles': profiles, 'reboot': reboot, 'admin': admin, 'basis': basis,
         'refs': refs or []}
    if targets is not None: c['targets'] = targets
    if eval_: c['eval'] = eval_
    if targetsFn: c['targetsFn'] = targetsFn
    if toggle: c['toggle'] = toggle
    if applies:
        # minUbr: a cumulative update of the release minBuild names brought the setting; later builds have it.
        if 'minUbr' in applies:
            assert isinstance(applies.get('minBuild'), int) and isinstance(applies['minUbr'], int) and applies['minUbr'] > 0, \
                id + ': minUbr needs minBuild, both whole numbers'
        c['applies'] = applies
    if stage: c['stage'] = stage
    if runtimeFn: c['runtimeFn'] = runtimeFn
    # runtimeDefault: Windows may turn the protection on by default without setting the values the check reads.
    # When every value that does not pass is not set and runtimeFn says it runs, the check passes.
    if runtimeDefault:
        assert runtimeFn and targets, id + ': runtimeDefault needs runtimeFn and targets'
        c['runtimeDefault'] = True
    if dynAllow: c['dynAllow'] = dynAllow
    # vmNote: added to the detail when the check fails or warns on a virtual machine, where the fix is a setting
    # of the machine on its host.
    if vmNote:
        assert vmNote.isascii() and vmNote.endswith('.'), id + ': vmNote is a sentence of ASCII'
        c['vmNote'] = vmNote
    if info: c['info'] = True
    if data is not None: c['data'] = data
    CHECKS.append(c)

E = ['Essential', 'Strict']
S = ['Strict']
N = []
DEFENDER = {'defender': True}
# Network protection, controlled folder access, the cloud block level and the extended cloud timeout came with
# Windows 10 1709 (build 16299); on older builds the preference is stored and does nothing.
DEFENDER_1709 = {'defender': True, 'minBuild': 16299}
NOTHOME = {'notFamilies': ['Home']}
DOMAIN = {'domainJoined': True}
JOINED = {'joined': True}  # joined to a domain or to Microsoft Entra ID
WINFW = {'windowsFirewall': True}

# The security updates of October 13 and November 10, 2026 that brought new registry values, per release (Windows 11
# release information, and the page of each KB).
_B2026_10 = {'date': '2026-10-13', 'builds': [{'build': 26100, 'ubr': 9711, 'kb': 'KB5127648'}, {'build': 26200, 'ubr': 9711, 'kb': 'KB5127648'},
             {'build': 26300, 'ubr': 9711, 'kb': 'KB5127648'}, {'build': 28000, 'ubr': 3231, 'kb': 'KB5127646'}]}
# The updates that brought the ReFS mount setting (KB5130741) and NTLM signing (KB5135557), by the page of each update.
_REFS_2026_10 = {'date': '2026-10-13', 'builds': [
    {'build': 14393, 'ubr': 9612, 'kb': 'KB5126868'}, {'build': 17763, 'ubr': 9376, 'kb': 'KB5126651'}, {'build': 19044, 'ubr': 7807, 'kb': 'KB5126657'},
    {'build': 19045, 'ubr': 7807, 'kb': 'KB5126657'}, {'build': 22631, 'ubr': 7652, 'kb': 'KB5126653'}, {'build': 26100, 'ubr': 9711, 'kb': 'KB5127648'},
    {'build': 26200, 'ubr': 9711, 'kb': 'KB5127648'}, {'build': 26300, 'ubr': 9711, 'kb': 'KB5127648'}, {'build': 28000, 'ubr': 3231, 'kb': 'KB5127646'}]}
_NTLM_2026_11 = {'date': '2026-11-10', 'builds': [
    {'build': 14393, 'ubr': 9688, 'kb': 'KB5131291'}, {'build': 17763, 'ubr': 9487, 'kb': 'KB5131085'}, {'build': 19044, 'ubr': 7846, 'kb': 'KB5131096'},
    {'build': 19045, 'ubr': 7846, 'kb': 'KB5131096'}, {'build': 22631, 'ubr': 7711, 'kb': 'KB5131087'}, {'build': 26100, 'ubr': 9974, 'kb': 'KB5132061'},
    {'build': 26200, 'ubr': 9974, 'kb': 'KB5132061'}, {'build': 26300, 'ubr': 9974, 'kb': 'KB5132061'}, {'build': 28000, 'ubr': 3501, 'kb': 'KB5132059'}]}
HK_POL_SYS = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
R_CERTLISTS = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates'
R_EMUDHRA = 'https://www.microsoft.com/msrc/blog/2026/10/microsoft-response-to-compromised-emudhra-certificate-authority-keys'
HK_LSA = r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
HK_DNSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
HK_DEF_POL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'

CATEGORIES = [
    {'id': 'UPD', 'name': 'Updates & Lifecycle'},
    {'id': 'AV', 'name': 'Microsoft Defender Antivirus'},
    {'id': 'ASR', 'name': 'Attack Surface Reduction Rules'},
    {'id': 'FW', 'name': 'Windows Firewall'},
    {'id': 'NET', 'name': 'Network Protocols & Exposure'},
    {'id': 'RA', 'name': 'Remote Access'},
    {'id': 'CRED', 'name': 'Credential Protection'},
    {'id': 'ACCT', 'name': 'Local Accounts & Password Policy'},
    {'id': 'PRIV', 'name': 'Privilege & UAC'},
    {'id': 'EXEC', 'name': 'Execution & Content Trust'},
    {'id': 'LOG', 'name': 'Logging & Visibility'},
    {'id': 'PLAT', 'name': 'Platform & Boot Integrity'},
    {'id': 'DATA', 'name': 'Data Protection'},
    {'id': 'SVC', 'name': 'Security Service Integrity'},
    {'id': 'PERS', 'name': 'Persistence & Tampering Indicators'},
    {'id': 'LOCK', 'name': 'Lockdown (opt-in)'},
    {'id': 'MSB', 'name': 'Microsoft Security Baseline'},
]

# =========================================================== UPD
# Sources of UPD-SUPPORT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - All end dates of Windows 10 1507-22H2 and Windows 11 21H2-26H2, 26H1, Home/Pro and Enterprise/Education. each date of the
#   table agrees (the lifecycle pages give the next morning in UTC).
#   [https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro ; windows-10-enterprise-and-education ;
#   windows-11-home-and-pro ; windows-11-enterprise-and-education ;
#   https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information]
# - LTSC/LTSB 2015, 2016, 2019, 2021, 2024 and the IoT editions. agree.
#   [https://learn.microsoft.com/en-us/lifecycle/products/windows-10-2015-ltsb ; windows-10-2016-ltsb ;
#   windows-10-enterprise-ltsc-2019 ; windows-10-enterprise-ltsc-2021 ; windows-10-iot-enterprise-ltsc-2021 ;
#   windows-11-enterprise-ltsc-2024 ; windows-11-iot-enterprise-ltsc-2024]
# - ESU years of 22H2, LTSB 2016 (IoT edition too) and LTSC 2021 (not IoT). agree.
#   [https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates ;
#   https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021]
# - no source found: Consumer ESU to 2027-10-12. not proven by a Microsoft page I could open. [support.microsoft.com and
#   www.microsoft.com refused my requests (403); press reports of June 2026 name that date and cite the Microsoft page]
# - Last revisions without ESU: 19045.6466, 14393.9612. KB5071959 (November 11, 2025) and KB5126868; the next updates are ESU.
#   [https://learn.microsoft.com/en-us/windows/release-health/release-information ;
#   https://support.microsoft.com/help/5134123]
# - was wrong in 1.34.0: KB5121794 as source of the dates. that page is the enablement package of 26H2 and holds no support
#   dates. [https://support.microsoft.com/kb/5121794]
# UPD-SUPPORT, 1.35.0 (R-528): the page that was cited (KB5121794) is the enablement package of 26H2 and holds no
# dates. They are on the lifecycle pages of Windows 11 Home and Pro and of Enterprise and Education, and on the
# release information pages. That the consumer ESU of Windows 10 runs to October 12, 2027 could not be read on a page
# of Microsoft here (they refused the request), only in the press.
chk('UPD-SUPPORT', 'UPD', 'Windows version still receives security updates', 'Critical',
    ['T1190', 'T1203', 'T1068'],
    'An out-of-support build stops receiving security fixes, so every new Windows CVE stays exploitable indefinitely. Poor patch management is one of the ten misconfigurations NSA/CISA red teams find most often.',
    'Run a Windows 11 release inside its servicing window (Home/Pro 24 months, Enterprise/Education 36 months), or, where Microsoft sells them (Windows 10 22H2, LTSB 2016, LTSC 2021), take part in Extended Security Updates.',
    'Depends on install date; Windows does not upgrade feature releases on managed devices automatically.',
    'None', 'Upgrading the feature release is an OS update, not a setting; plan it through your normal update channel.',
    N, eval_='Test-PlOsSupport', basis='VERIFIED: the lifecycle pages of Windows 11 (24H2 Home/Pro ended 2026-10-13; Ent/Edu 2027-10)',
    refs=['https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro', 'https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education', R_AA23])
# Sources of UPD-RECENT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Monthly updates on the second Tuesday. one cumulative security update a month.
#   [https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle]
# - no source found: 45 and 75 days. a choice of the tool; no Microsoft threshold found, as the basis says.
chk('UPD-RECENT', 'UPD', 'Latest quality update installed recently', 'High', ['T1190', 'T1203'],
    'Monthly cumulative updates close actively exploited vulnerabilities; a device that has not installed one in 45+ days is likely missing fixes for exploited CVEs.',
    'Newest installed cumulative update is less than 45 days old.', 'Windows Update installs monthly updates automatically unless deferred or blocked.',
    'None', 'Read-only. Install pending updates through Windows Update.',
    N, eval_='Test-PlPatchRecency', basis='INFERENCE: install time of the newest cumulative update package in the servicing store (Win32_QuickFixEngineering dates when there is none); 45-day threshold is a policy choice' '. VERIFIED (1.35.0): Monthly updates on the second Tuesday: one cumulative security update a month', refs=[R_AA23, 'https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle'])
# Sources of UPD-POLICY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NoAutoUpdate, AUOptions 1. as claimed. [https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings]
# - only partly so in 1.34.0: AUOptions absent = 4. the policy text calls 3 the default setting; no page gives a number for
#   "not set" on Windows 10/11. [C:\Windows\PolicyDefinitions\en-US\WindowsUpdate.adml]
# - only partly so in 1.34.0: AUOptions 5 and 7 are fine. 5 is not available in Windows 10 or later, 7 is for Windows Server
#   2016+ only. [https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings]
# - DisableWindowsUpdateAccess. machine policy, this key and name: VERIFIED. [C:\Windows\PolicyDefinitions\ICM.admx
#   (RemoveWindowsUpdate_ICM)]
# UPD-POLICY, 1.35.0 (R-528): DisableWindowsUpdateAccess is in ICM.admx. What "not set" means for AUOptions is an
# assumption: the text of the policy calls 3 the default of the setting, and no page names a number for Windows 10 and
# 11. 5 is not available there and 7 is for servers (Manage additional Windows Update settings), and both still
# update, so they pass.
chk('UPD-POLICY', 'UPD', 'Windows Update not disabled by policy', 'High', ['T1685'],
    'Policies that disable automatic updates or block access to Windows Update freeze the patch level. Malware and careless tuning scripts both set these values.',
    'NoAutoUpdate and DisableWindowsUpdateAccess absent or 0; AUOptions absent or not 1.', 'Not configured (updates enabled).',
    'Low', 'Removing the values returns Windows Update to its default behavior. Managed devices may intentionally defer updates through WSUS or Intune instead.',
    E, targets=[
        reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoUpdate', None, eff=0, cmp='in', ok=[0]),
        reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DisableWindowsUpdateAccess', None, eff=0, cmp='in', ok=[0]),
        # 2 to 5 and 7 are the choices of "Configure Automatic Updates"; 1 turns automatic updates off. Not set,
        # Windows downloads and installs updates by itself, as with 4.
        reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'AUOptions', None, eff=4, cmp='in', ok=[2, 3, 4, 5, 7]),
    ], basis='VERIFIED: NoAutoUpdate and AUOptions (1: Keep my computer up to date is disabled in Automatic Updates), Manage additional Windows Update settings; the other values of AUOptions are those WindowsUpdate.admx offers; VERIFIED: ICM.admx (DisableWindowsUpdateAccess); INFERENCE: that Windows acts as with 4 when AUOptions is not set', refs=[R_WUSET, R_AA23])
# Sources of UPD-PENDING, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - RebootRequired, PendingFileRenameOperations. "Auto Update\RebootRequired"; PendingFileRenameOperations and
#   PendingFileRenameOperations2. [strings in C:\Windows\System32\wuaueng.dll and smss.exe]
# - no source found: CBS RebootPending. holds RebootRequired and ReservesRebootPending, not the plain key name as one string;
#   stays INFERENCE. [cbscore.dll of the servicing stack]
chk('UPD-PENDING', 'UPD', 'Pending reboot to finish servicing', 'Low', [],
    'Updates staged but awaiting restart are not protecting the system yet.',
    'No pending reboot.', 'n/a', 'None', 'Read-only. Restart to complete servicing.', N,
    eval_='Test-PlPendingReboot', basis='INFERENCE: CBS RebootPending / WU RebootRequired / PendingFileRenameOperations')

# =========================================================== AV
# Sources of AV-PRIMARY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: With another antivirus Defender is disabled, or passive when onboarded to MDE or with Smart App
#   Control on. Table for Windows 10/11 clients: other AV + SAC Evaluation or On = passive (onboarded or not); other AV, not
#   onboarded, SAC Off = disabled.
#   [https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility]
# - no source found: productState decoding (enabled / up to date). No Microsoft page describes the bits; the one local sample
#   agrees with the decoding, so INFERENCE is right. [Get-CimInstance root\SecurityCenter2 on the test PC: 401664 (0x062100)
#   while real-time protection was off]
# AV-PRIMARY, 1.35.0 (R-528): Defender goes passive beside another antivirus with Smart App Control in evaluation mode
# too, not only with it on (microsoft-defender-antivirus-compatibility, Microsoft Learn).
chk('AV-PRIMARY', 'AV', 'An antivirus product is active and up to date', 'Critical', ['T1685'],
    'With no active real-time antivirus, commodity malware and ransomware run unchallenged. If another antivirus is registered, Defender steps aside (disabled, or passive on a PC in Microsoft Defender for Endpoint or with Smart App Control on or in evaluation mode) and the Defender checks in this tool become informational.',
    'At least one registered AV product reports enabled and up to date.', 'Microsoft Defender Antivirus active.',
    'None', 'Read-only (Windows Security Center, client SKUs only).', N,
    eval_='Test-PlAvProducts', basis='INFERENCE: root\\SecurityCenter2 AntiVirusProduct productState decoding is undocumented but widely used')
# Sources of AV-DEFACTIVE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: Passive mode only for MDE or Smart App Control on. SAC Evaluation gives passive mode as well.
#   [https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility]
# - ASR, network protection, CFA, cloud protection and PUA run in active mode only. Feature table: these need active mode.
#   [https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility]
# - only partly so in 1.34.0: AMRunningMode values Normal, Passive, EDR Block Mode. The provider holds the names Normal,
#   Passive Mode, SxS Passive Mode, EDR Block Mode, Passive Audit Mode and Not running. [MpSvc.dll and
#   ProtectionManagement.dll of platform 4.18.26110.10;
#   https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode]
chk('AV-DEFACTIVE', 'AV', 'Microsoft Defender Antivirus is the active antivirus (review)', 'Medium', ['T1685'],
    'With another antivirus on, Defender is disabled, or passive on a PC in Microsoft Defender for Endpoint, and its attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection do not run. What protects the PC then depends on the other product, which may have no behavior-based blocking (EDR).',
    'Defender active (running mode Normal), or the other antivirus reviewed and known to cover what Defender would do', 'Active, unless another antivirus is installed',
    'None', 'Read-only. Palisade does not install or remove antivirus products.', N,
    eval_='Test-PlDefenderActive',
    basis='VERIFIED: Microsoft Defender Antivirus compatibility with other security products (with a non-Microsoft antivirus, Defender goes into disabled mode on a Windows client not onboarded to Defender for Endpoint, or passive mode with Smart App Control on; network protection, attack surface reduction rules, controlled folder access, cloud-delivered protection and PUA protection run in active mode only); Microsoft Defender Antivirus in passive mode (AMRunningMode Normal, Passive, EDR Block Mode); INFERENCE: Security Center productState decoding, as AV-PRIMARY', refs=[R_DEFCOMPAT, R_DEFPASSIVE])
# Sources of AV-RTP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default on; False keeps it on. AllowRealtimeMonitoring default 1; policy text: not configured = on.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender ;
#   C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml]
# - Tamper protection ignores attempts to turn it off. Real-time protection is on the list of locked settings.
#   [https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview]
chk('AV-RTP', 'AV', 'Defender real-time protection on', 'Critical', ['T1685'],
    'Real-time protection is the on-access scanner. Disabling it is the first thing hands-on-keyboard operators do before staging tools.',
    'DisableRealtimeMonitoring = False', 'On', 'Low', 'With Tamper Protection on, Windows ignores attempts to turn this off, which is intended.',
    E, targets=[mp('DisableRealtimeMonitoring', False, def_=False)], toggle='Defender real-time protection on',
    applies=DEFENDER, runtimeFn='Get-PlRtpRuntime', basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
# Sources of AV-BEHAV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default on. AllowBehaviorMonitoring default 1.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender ;
#   C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml]
# - Locked by tamper protection. listed. [https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview]
chk('AV-BEHAV', 'AV', 'Defender behavior monitoring on', 'High', ['T1685', 'T1059'],
    'Behavior monitoring catches fileless and living-off-the-land activity that has no file on disk to scan.',
    'DisableBehaviorMonitoring = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableBehaviorMonitoring', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
# Sources of AV-IOAV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default on. AllowIOAVProtection default 1; scans downloaded files and attachments.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender ;
#   C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml]
chk('AV-IOAV', 'AV', 'Defender scans downloads and attachments', 'High', ['T1566.001', 'T1105'],
    'IOAV scanning inspects files as browsers and mail clients write them, before the user opens the payload.',
    'DisableIOAVProtection = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableIOAVProtection', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
# Sources of AV-SCRIPT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - False = script scanning on, default on. default 1 = allowed; not configured = enabled.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (AllowScriptScanning) ;
#   C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml]
# - The Set-MpPreference wording is inverted. the sentence reads the wrong way round.
#   [https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference]
chk('AV-SCRIPT', 'AV', 'Defender script scanning on', 'High', ['T1059.001', 'T1059.005', 'T1059.007'],
    'Script scanning (with AMSI) inspects PowerShell, VBScript and JScript content at execution time, including deobfuscated buffers.',
    'DisableScriptScanning = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableScriptScanning', False, def_=False)], applies=DEFENDER,
    basis='INFERENCE: Set-MpPreference page wording for this parameter is inverted; standard semantics assumed', refs=[R_MPPREF])
# Sources of AV-ARCHIVE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default on. .zip/.rar/.cab scanned unless turned off. [C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml ;
#   https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus]
# - no source found: Real-time protection behaves the same. no page says this for archives.
# - no source found: ISO. the pages name .zip, .rar and .cab, not .iso.
chk('AV-ARCHIVE', 'AV', 'Defender scans archive files', 'Low', ['T1027'],
    'Malware is commonly delivered inside ZIP/RAR/ISO containers; skipping archives leaves the payload unscanned until extraction.',
    'DisableArchiveScanning = False', 'On', 'Low', 'Slightly longer scans.', E,
    targets=[mp('DisableArchiveScanning', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
# Sources of AV-MAPS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0/1/2 = disabled/basic/advanced; default on. on by default; Basic and Advanced are the same on Windows 10/11.
#   [https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure]
# - ASR rules, BAFS and network protection need it. cloud protection listed as dependency.
#   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
chk('AV-MAPS', 'AV', 'Cloud-delivered protection (MAPS) on', 'High', ['T1204.002'],
    'Cloud protection supplies verdicts for never-before-seen files within seconds; without it Defender relies on local signatures only, and several ASR rules (prevalence, obfuscated scripts, ransomware) stop working.',
    'MAPSReporting = Advanced (2)', 'Advanced', 'Low', 'Sends file metadata to Microsoft.', E,
    targets=[mp('MAPSReporting', 2, ok=[1, 2], def_=2)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (0 Disabled, 1 Basic, 2 Advanced)', refs=[R_MPPREF, R_CLOUD])
# Sources of AV-SAMPLES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 prompt, 1 safe, 2 never, 3 all; default 1. SubmitSamplesConsent default 1.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender]
# - BAFS needs 1 or 3. policy text of block at first sight. [C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml]
chk('AV-SAMPLES', 'AV', 'Automatic sample submission on', 'Medium', ['T1204.002'],
    'Block-at-first-sight needs automatic sample submission. With samples set to never send, unknown files are not detonated in the cloud.',
    'SubmitSamplesConsent = Send safe samples (1) or Send all (3)', 'Send safe samples', 'Low',
    'Sends suspicious files (without personal data, for safe samples) to Microsoft.', E,
    targets=[mp('SubmitSamplesConsent', 1, ok=[1, 3], def_=1)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP / Set-MpPreference (0 prompt, 1 safe, 2 never, 3 all)', refs=[R_MPPREF, R_DEFCSP])
# Sources of AV-BAFS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Holds brand-new or self-built programs. only executables (and some scripts) downloaded from the
#   Internet or coming from the Internet zone are checked.
#   [https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus]
# - 10 s by default, up to 60. 10 s plus up to 50 s.
#   [https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference]
# AV-BAFS, 1.35.0 (R-528): the effect said that a program somebody built on the PC is held. Only files from the
# internet are: executables that were downloaded or carry the Mark of the Web (Configure block at first sight,
# Microsoft Learn).
chk('AV-BAFS', 'AV', 'Block at first sight on', 'High', ['T1204.002'],
    'Holds new executables for a cloud verdict before first execution, which catches freshly compiled loaders.',
    'DisableBlockAtFirstSeen = False', 'On', 'Low', 'Brief delay on first launch of unknown files.', E,
    targets=[mp('DisableBlockAtFirstSeen', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Configure block at first sight', refs=[R_BAFS])
# Sources of AV-CLOUDLEVEL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0,1,2,4,6 and the meaning. values as in the catalog; 1709+.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender]
chk('AV-CLOUDLEVEL', 'AV', 'Cloud block level High or stricter', 'Medium', ['T1204.002'],
    'Raises how aggressively the cloud blocks unknown files. High catches more first-stage loaders at a modest false-positive cost.',
    'CloudBlockLevel = High (2), High+ (4) or Zero tolerance (6)', 'Default (0)', 'Medium',
    'More false positives on niche or self-built software. Test on developer workstations first.', S,
    targets=[mp('CloudBlockLevel', 2, ok=[2, 4, 6], def_=0)], applies=DEFENDER_1709,
    basis='VERIFIED: Defender CSP CloudBlockLevel (0 default, 1 moderate, 2 high, 4 high+, 6 zero tolerance)', refs=[R_DEFCSP, R_CLOUD])
# Sources of AV-CLOUDTIMEOUT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 10 s + up to 50 s. default 0 extra seconds; 1709+.
#   [https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender]
chk('AV-CLOUDTIMEOUT', 'AV', 'Extended cloud check timeout', 'Low', ['T1204.002'],
    'Gives the cloud more time (up to an extra 50 s) to analyze a suspicious file before it is allowed to run.',
    'CloudExtendedTimeout >= 20 (recommended 50)', '0', 'Low', 'Unknown files may take longer to open.', S,
    targets=[{'kind': 'MpPref', 'name': 'CloudExtendedTimeout', 'rec': 50, 'def': 0, 'cmp': 'ge', 'ok': [20]}],
    applies=DEFENDER_1709, basis='VERIFIED: Set-MpPreference (standard 10 s, extend by up to 50 s)', refs=[R_MPPREF])
# AV-NOTIFY (1.35.0, R-548): nobody sees that protection is off when the warnings are hidden, which malware and scripts that
# strip Windows down both do. Sources: WindowsDefenderSecurityCenter.admx and WindowsDefender.admx (1 hides, absent shows); ATT&CK
# T1685.003. Decision: warnings, tray icon and the areas about protection count; hiding the less important notifications
# (DisableEnhancedNotifications) and the areas on performance and family does not.
WSC = r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center'
chk('AV-NOTIFY', 'AV', 'Warnings of Windows Security are not hidden', 'Medium', ['T1685.003'],
    'With the warnings, the icon or whole pages of Windows Security hidden, people do not see that protection was switched off or that malware was found.',
    'DisableNotifications, HideSystray, UILockdown, HideSecureBoot and Notification_Suppress absent or 0', 'All absent (shown)', 'Low',
    'Hidden pages, the icon and the warnings appear again. Organizations hide them on purpose where a security team gets the warnings instead.', E,
    targets=[reg(WSC + r'\Notifications', 'DisableNotifications', 0, eff=0), reg(WSC + r'\Systray', 'HideSystray', 0, eff=0)] +
            [reg(WSC + '\\' + a, 'UILockdown', 0, eff=0) for a in ('Virus and threat protection', 'Firewall and network protection', 'App and Browser protection', 'Device security', 'Account protection')] +
            [reg(WSC + r'\Device security', 'HideSecureBoot', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration', 'Notification_Suppress', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration', 'UILockdown', 0, eff=0)],
    basis='VERIFIED: WindowsDefenderSecurityCenter.admx and WindowsDefender.admx of Windows 11 26H2 (1 hides, not configured shows)')
# AV-DEVDRIVE (1.35.0, R-555). Source: refs.admx (EnableDevDrive: "the default policy is to enable developer volumes while allowing
# antivirus filter to attach") and Policy CSP FileSystem. Decision: 0 fails with or without a Dev Drive, as it waits for the next.
chk('AV-DEVDRIVE', 'AV', 'A Dev Drive is scanned for malware', 'Medium', ['T1685', 'T1564'],
    'A Dev Drive can be set up so that no antivirus sees what happens on it, which makes it a place for malware to work undisturbed.',
    'FltmgrDevDriveAllowAntivirusFilter absent or 1', 'Absent (antivirus may attach)', 'Low', 'Building software on a Dev Drive gets slower where the antivirus was kept out before.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Policies', 'FltmgrDevDriveAllowAntivirusFilter', 1, eff=1)], applies={'minBuild': 22621}, reboot=True,
    basis='VERIFIED: refs.admx and .adml (EnableDevDrive, with the restart it needs) and Policy CSP FileSystem', refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem'])
# Sources of AV-PUA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Default Disabled (0). Since security intelligence 1.329.495.0: audit mode by default on Windows 10/11
#   not in MDE; onboarded: block on Windows 10 2004+, audit on Windows 11 22H2+.
#   [https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus]
# - was wrong in 1.34.0: Default Disabled (0). consistent with audit as the default (who set it is not recorded).
#   [Get-MpPreference on the test PC (26300, not onboarded): PUAProtection = 2]
# - 0/1/2. Disabled, Enabled, AuditMode. [https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference]
# AV-PUA, 1.35.0 (R-528): the default was given as off. Microsoft: since security intelligence 1.329.495.0 it is audit
# mode (2) on Windows 10 and 11, and block (1) on Windows 10 2004 and later that is onboarded to Defender for Endpoint
# (detect-block-potentially-unwanted-apps, Microsoft Learn). Get-MpPreference on the Windows 11 test PC gives 2. The
# Policy CSP still says 0. Audit does not pass: it blocks nothing.
chk('AV-PUA', 'AV', 'Potentially unwanted app (PUA) blocking on', 'Medium', ['T1204.002', 'T1219'],
    'PUA blocking stops bundleware, crypto-miners and dual-use tools (including some remote access tools) that are not classified as malware.',
    'PUAProtection = Enabled (1)', 'Audit (2): recorded, not blocked; block (1) on Windows 10 2004 and later in Microsoft Defender for Endpoint', 'Low',
    'Some free-software installers with bundled offers will be blocked.', E,
    targets=[mp('PUAProtection', 1, ok=[1], def_=2)], toggle='Block potentially unwanted apps', applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)', refs=[R_MPPREF, 'https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus'])
# Sources of AV-NETPROT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Applies to all editions. Requirements name Windows 10/11 Pro or Enterprise.
#   [https://learn.microsoft.com/en-us/defender-endpoint/network-protection ;
#   https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection]
# - only partly so in 1.34.0: Blocks low-reputation sites. known bad is blocked; unknown or uncertain reputation gives a
#   warning the user can pass unless warn is converted to block.
#   [https://learn.microsoft.com/en-us/defender-endpoint/network-protection]
# - Needs RTP, behavior monitoring, cloud protection; up to two hours. as claimed.
#   [https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection]
# AV-NETPROT, 1.35.0 (R-528): a site of unknown reputation gives a warning that the user can pass, not a block
# (EnableConvertWarnToBlock makes it one), and Microsoft names Windows 10 and 11 Pro and Enterprise as supported
# (network-protection, Microsoft Learn). Whether Home obeys is not stated there, so the check still runs on it.
chk('AV-NETPROT', 'AV', 'Network protection in block mode', 'High', ['T1189', 'T1071.001', 'T1566.002'],
    'Network protection applies SmartScreen reputation to all outbound connections from every process (not just Edge), blocking phishing, C2 and exploit-kit domains.',
    'EnableNetworkProtection = Enabled (1)', 'Disabled (0)', 'Low',
    'Sites known as bad are blocked; for one of unknown reputation the user gets a warning that can be passed. Microsoft lists Pro and Enterprise as supported, not Home. Audit mode (2) only records what it would block, so it does not pass.', E,
    targets=[mp('EnableNetworkProtection', 1, ok=[1], def_=0)], toggle='Network protection (block)', applies=DEFENDER_1709,
    basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)', refs=[R_MPPREF])
# Sources of AV-CFA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Protects Documents, Pictures, Desktop. Default folders: Documents, Favorites, Music, Pictures, Videos
#   and their Public twins (no Public Favorites), plus boot sectors. Desktop is not in the list.
#   [https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders]
# - PowerShell not trusted; audit first; 3 = disk sectors only. as claimed.
#   [https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender]
chk('AV-CFA', 'AV', 'Controlled folder access (ransomware protection)', 'Medium', ['T1486'],
    'Blocks untrusted processes from modifying files in protected folders (Documents, Pictures, Desktop...), which blunts ransomware encryption of user data.',
    'EnableControlledFolderAccess = Enabled (1)', 'Disabled (0)', 'High',
    'Legitimate apps that save to Documents may be blocked until allowed, PowerShell transcripts written there among them. Start in audit mode (2) on production machines.', S,
    targets=[mp('EnableControlledFolderAccess', 1, ok=[1], def_=0)], toggle='Ransomware: controlled folder access',
    applies=DEFENDER_1709, basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode); Policy CSP Defender (3 blocks writes to disk sectors only and lets untrusted apps change files in protected folders, so it does not pass)', refs=[R_MPPREF, R_DEFCSP])
# Sources of AV-TAMPER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: Only Windows Security or Intune can change it. also the Defender portal and Configuration
#   Manager tenant attach. [https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview]
# - On for most MDE devices. on by default with built-in protection.
#   [https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview]
# - no source found: On for consumers by default. no current Microsoft page states the consumer default.
# - only partly so in 1.34.0: IsTamperProtected False = not protected. configuration protection (preview, platform
#   4.18.26060.3004+) replaces tamper protection, which then reads off.
#   [https://learn.microsoft.com/en-us/defender-endpoint/secure-controlled-configuration]
# AV-TAMPER, 1.35.0 (R-528): the Defender portal and the tenant attach of Configuration Manager change it as well
# (tamper-protection-overview, Microsoft Learn). No page states the default of a PC of a consumer today.
chk('AV-TAMPER', 'AV', 'Defender Tamper Protection on', 'High', ['T1685'],
    'Tamper Protection prevents local admins and malware from disabling Defender components through PowerShell, the registry or Group Policy.',
    'Tamper Protection on', 'On for consumer and most MDE-onboarded devices', 'None',
    'Tamper Protection cannot be changed by scripts; turn it on in Windows Security > Virus & threat protection settings, or through Intune, the Microsoft Defender portal or Configuration Manager with tenant attach.', N,
    eval_='Test-PlTamperProtection', applies=DEFENDER, basis='INFERENCE: Get-MpComputerStatus IsTamperProtected', refs=[R_MPPREF])
# Sources of AV-SIGAGE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Property AntivirusSignatureAge in days. present. [Get-MpComputerStatus on the test PC]
# - 3 / 7 day limits. Windows itself calls security intelligence out of date after 7 days by default; 3 days is the tool's
#   own, stricter choice. [C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml (SignatureUpdate_AVSignatureDue)]
chk('AV-SIGAGE', 'AV', 'Defender security intelligence is current', 'High', ['T1685'],
    'Stale signatures miss current malware families; signatures older than a week usually mean updates are blocked or broken.',
    'Antivirus signature age <= 3 days', 'Updated several times a day', 'None', 'Read-only. Run Update-MpSignature or Windows Update.', N,
    eval_='Test-PlSignatureAge', applies=DEFENDER, basis='INFERENCE: Get-MpComputerStatus AntivirusSignatureAge')
# Sources of AV-EXCL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Policy can hide exclusions from administrators. 1809+, default 0; hidden from Get-MpPreference and the registry editor.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (HideExclusionsFromLocalAdmins)]
chk('AV-EXCL', 'AV', 'No broad or suspicious Defender exclusions', 'High', ['T1685', 'T1564.012'],
    'Attackers add exclusions (whole drives, %TEMP%, user profiles, .exe/.ps1 extensions, powershell.exe) so their tooling is never scanned. The exclusions of attack surface reduction rules, the programs allowed through controlled folder access, and the exclusions of brute-force and remote encryption protection open the same kind of hole in those protections. Any exclusion is non-default and deserves review.',
    'No exclusions, or only narrow, documented application paths.', 'None configured', 'None',
    'Read-only here; remove unneeded exclusions in Windows Security or with Remove-MpPreference after review.', N,
    eval_='Test-PlDefenderExclusions', admin=True, applies=DEFENDER,
    basis='INFERENCE: Get-MpPreference Exclusion* plus policy Exclusions keys; non-admins cannot read exclusions. VERIFIED (1.21.0): AttackSurfaceReductionOnlyExclusions and ControlledFolderAccessAllowedApplications (Set-MpPreference); INFERENCE: AttackSurfaceReductionRules_RuleSpecificExclusions, BruteForceProtectionExclusions and RemoteEncryptionProtectionExclusions, named only in the Defender WMI class and CSP',
    refs=[R_MPPREF])
# Sources of AV-POLICYOFF, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value names. all but DisableAntiVirus. [C:\Windows\PolicyDefinitions\WindowsDefender.admx]
# - DisableAntiVirus. named beside DisableAntiSpyware as a legacy switch; ignored on MDE devices from platform 4.18.2108.4.
#   [https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware]
# - only partly so in 1.34.0: 0 is neutral. Disabled (0) makes Defender run whatever other antivirus is installed; Microsoft
#   recommends leaving it not configured. [C:\Windows\PolicyDefinitions\en-US\WindowsDefender.adml
#   (DisableAntiSpywareDefender)]
# AV-POLICYOFF, 1.35.0 (R-528): the names are those of the policies in WindowsDefender.admx. DisableAntiSpyware = 0 is
# not quite the same as not set: it keeps Defender running beside another antivirus, and Microsoft recommends not to
# set it (WindowsDefender.adml). It lowers nothing, so it passes.
chk('AV-POLICYOFF', 'AV', 'Defender not disabled through policy registry values', 'Critical', ['T1685'],
    'Values such as DisableAntiSpyware or the Real-Time Protection policy keys are classic tampering. Current Defender platforms ignore some of them when Tamper Protection is on, but their presence still means something tried to switch Defender off.',
    'Policy disable values absent or 0.', 'Not configured', 'Low',
    'Removing these values has no downside unless an enterprise intentionally runs another AV, in which case Windows switches Defender off by itself.', E,
    targets=[
        reg(HK_DEF_POL, 'DisableAntiSpyware', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL, 'DisableAntiVirus', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL + r'\Real-Time Protection', 'DisableRealtimeMonitoring', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL + r'\Real-Time Protection', 'DisableBehaviorMonitoring', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL + r'\Real-Time Protection', 'DisableOnAccessProtection', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL + r'\Real-Time Protection', 'DisableIOAVProtection', None, eff=0, cmp='in', ok=[0]),
        reg(HK_DEF_POL + r'\Real-Time Protection', 'DisableScanOnRealtimeEnable', None, eff=0, cmp='in', ok=[0]),
    ], basis='VERIFIED: WindowsDefender.admx of Windows 11 26H2 (the names, and that 0 for DisableAntiSpyware runs Defender whatever other antivirus is installed)' '. VERIFIED (1.35.0): DisableAntiVirus: named beside DisableAntiSpyware as a legacy switch; ignored on MDE devices from platform 4.18.2108.4',
    refs=['https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware'])
# Sources of AV-AMSIPROV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AMSI\Providers + CLSID InprocServer32. provider registration described.
#   [https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience]
chk('AV-AMSIPROV', 'AV', 'An AMSI provider is registered, with its DLL on disk', 'High', ['T1685'],
    'The Antimalware Scan Interface lets AV inspect script content after deobfuscation. With no provider registered, or none whose DLL is there, PowerShell/VBA/JScript buffers are never inspected. A provider that is not signed is judged in the inventory under PERS-EVASION (1.24.0: one check per place).',
    'One or more providers under HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers with the DLL present', 'Defender (or the active AV) registers a signed provider', 'None',
    'Read-only. A missing provider usually means AV tampering or a broken AV install; reinstall or repair the antivirus.', N,
    eval_='Test-PlAmsiProviders', basis='INFERENCE: AMSI provider registration key and COM InprocServer32 path; the DLL read from disk (1.24.0: its signature is judged under PERS-EVASION)')
# Sources of AV-AMSIWSH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AmsiEnable under Windows Script\Settings is read by VBScript/JScript. both strings are in the four files.
#   [C:\Windows\System32\vbscript.dll, jscript.dll and the SysWOW64 copies]
# - no source found: HKLM is read as well as HKCU. strings do not show which hive; no Microsoft page found.
# - only partly so in 1.34.0: Applies to JScript in general. jscript9 and jscript9Legacy have the key but not the value name.
#   [C:\Windows\System32\jscript9*.dll]
# AV-AMSIWSH, 1.35.0 (R-528): the values under HKLM are read as a precaution: jscript.dll and vbscript.dll of Windows
# 11 26H2 hold the key and the value name, and not which hive they open. No page of Microsoft describes the value.
chk('AV-AMSIWSH', 'AV', 'AMSI not disabled for Windows Script Host', 'Critical', ['T1685'],
    'Setting AmsiEnable = 0 under Windows Script\\Settings switches off AMSI scanning for VBScript/JScript run by wscript/cscript. It is a known evasion value with no legitimate use.',
    'AmsiEnable absent or 1 (HKCU and HKLM)', 'Absent (AMSI on)', 'Low', 'Removing the value restores default AMSI behavior.', E,
    targets=[
        reg(r'HKCU\Software\Microsoft\Windows Script\Settings', 'AmsiEnable', None, eff=1, cmp='in', ok=[1]),
        reg(r'HKLM\SOFTWARE\Microsoft\Windows Script\Settings', 'AmsiEnable', None, eff=1, cmp='in', ok=[1]),
        reg(r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows Script\Settings', 'AmsiEnable', None, eff=1, cmp='in', ok=[1]),
    ], basis='INFERENCE: documented in public threat research; no Microsoft primary doc')

# =========================================================== ASR
ASR_RULES = [
    # guid, short, name, sev, attack, rec, ok, profiles, impact, note
    # Sources of ASR-VULNDRV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Blocks saving, not loading of present drivers. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: Old hardware, overclocking or RGB tools can fail to install. Not on the page.
    ('56a863a9-875e-4185-98a7-b882c64b5ce5', 'VULNDRV', 'Block abuse of exploited vulnerable signed drivers', 'High', ['T1068', 'T1014'], 1, [1], E, 'Low',
     'Standard protection rule. Blocks writing known-vulnerable signed drivers to disk (BYOVD). It does not unload drivers that are already present.'),
    # Sources of ASR-LSASS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - only partly so in 1.34.0: Redundant "when LSA protection or Credential Guard is on". The note says the rule is not
    #   required and adds nothing if LSA protection is on; Credential Guard is only recommended beside it.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Many audit events, no warn mode, Quest DirSync. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'LSASS', 'Block credential stealing from LSASS', 'High', ['T1003.001'], 1, [1], E, 'Low',
     'Standard protection rule. Microsoft says it is redundant when LSA protection or Credential Guard is on, but harmless. Expect a high volume of audit events. Warn mode is not supported.'),
    # Sources of ASR-WMIPERSIST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Configuration Manager: test in audit mode first. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: Monitoring agents with WMI subscriptions can fail. Not on the page.
    ('e6db77e5-3df2-4cf1-b95a-636979351e5b', 'WMIPERSIST', 'Block persistence through WMI event subscription', 'High', ['T1546.003'], 1, [1], E, 'Low',
     'Standard protection rule. If Configuration Manager is in use, test in audit mode first.'),
    # Sources of ASR-OFFICECHILD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Word, Excel, PowerPoint, OneNote, Access; only with Office under Program Files. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('d4f940ab-401b-4efc-aadc-ad5f3c50688a', 'OFFICECHILD', 'Block all Office applications from creating child processes', 'High', ['T1204.002', 'T1566.001', 'T1059'], 1, [1, 6], S, 'Medium',
     'Breaks Office add-ins and macros that legitimately spawn processes. Enforced only when Office is installed under Program Files.'),
    # Sources of ASR-EMAILEXE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Outlook and webmail; executables and scripts. As stated, and also archives such as .zip.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: "Rarely breaks legitimate workflows". No source.
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'EMAILEXE', 'Block executable content from email client and webmail', 'High', ['T1566.001'], 1, [1, 6], S, 'Low',
     'Rarely breaks legitimate workflows.'),
    # Sources of ASR-OBFUSCATED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Needs AMSI and cloud protection. Listed as dependencies.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - only partly so in 1.34.0: Covers PowerShell, VBScript and JavaScript. The page names only PowerShell as supported;
    #   nothing found for the other two.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'OBFUSCATED', 'Block execution of potentially obfuscated scripts', 'High', ['T1027', 'T1059.001'], 1, [1, 6], S, 'Medium',
     'Requires cloud-delivered protection. Occasionally flags minified or packed admin scripts.'),
    # Sources of ASR-JSVBSDL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Warn mode is supported; only LSASS and Office injection lack it. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Business programs that download and start installers by script can break. Said to be uncommon but real.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('d3e037e1-3eb8-44c8-a917-57927947596d', 'JSVBSDL', 'Block JavaScript or VBScript from launching downloaded executable content', 'High', ['T1059.007', 'T1059.005', 'T1105'], 1, [1, 6], S, 'Low',
     'Breaks old web-based installers and logon scripts that download and run a program. Warn mode is supported (Microsoft lists only the LSASS and Office injection rules as unsupported).'),
    # Sources of ASR-OFFICEEXE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - only partly so in 1.34.0: "Stops Office apps from writing executable files to disk". The page describes blocking of
    #   opening and running code written to disk, and of running untrusted files saved by macros.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Not affected by the Office location. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('3b576869-a4ec-4529-8536-b80a7769e899', 'OFFICEEXE', 'Block Office applications from creating executable content', 'High', ['T1204.002', 'T1566.001'], 1, [1, 6], S, 'Low',
     'Not affected by the Office install location.'),
    # Sources of ASR-OFFICEINJ, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Restart of Microsoft 365 Apps, no warn mode, BeyondTrust, Heimdal. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - was wrong in 1.34.0: Location of Office. The check says nothing; the page says it is enforced only with Office under
    #   Program Files. [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', 'OFFICEINJ', 'Block Office applications from injecting code into other processes', 'Medium', ['T1055'], 1, [1], S, 'Medium',
     'Requires restarting Microsoft 365 Apps. Known incompatibilities include BeyondTrust Privilege Guard and Heimdal. Warn mode is not supported.'),
    # Sources of ASR-OFFICECOMM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Outlook; only with Office under Program Files. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('26190899-1602-49e8-8b27-eb1d0a1ce869', 'OFFICECOMM', 'Block Office communication application from creating child processes', 'Medium', ['T1566.001', 'T1204.002'], 1, [1, 6], S, 'Low',
     'Applies to Outlook. Enforced only when Office is installed under Program Files.'),
    # Sources of ASR-ADOBECHILD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Child processes of Adobe Reader. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: "rare in practice". No source.
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 'ADOBECHILD', 'Block Adobe Reader from creating child processes', 'Medium', ['T1204.002', 'T1203'], 1, [1, 6], S, 'Low',
     'Rarely breaks legitimate workflows.'),
    # Sources of ASR-WIN32API, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Needs AMSI; not on Windows Server. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: "common in finance and engineering workbooks". No source; Microsoft says most organizations do not
    #   need such calls.
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 'WIN32API', 'Block Win32 API calls from Office macros', 'Medium', ['T1106', 'T1204.002'], 1, [1, 6], S, 'Medium',
     'Breaks legacy VBA that declares Win32 APIs. Client-only rule.'),
    # Sources of ASR-PSEXECWMI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Configuration Manager. Do not enable it with other methods on devices it manages; the client relies on WMI.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: Breaks RMM and remote support tools. Not on the page.
    # - Microsoft baseline. Audit, not Block; the check accepts both.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('d1e49aac-8f56-4280-b9ba-993a6d77406c', 'PSEXECWMI', 'Block process creations originating from PSExec and WMI commands', 'Medium', ['T1569.002', 'T1047'], 1, [1, 2, 6], S, 'High',
     'Configuration Manager depends heavily on WMI and breaks under this rule. Use audit mode (2) on SCCM-managed devices.'),
    # Sources of ASR-USB, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Copying from USB still works. The rule does not stop copying to disk.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - was wrong in 1.34.0: "only execution [from USB] is blocked"; copying "still works" as a way out. The copied files are
    #   blocked from running from disk as well.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - Microsoft baseline 25H2. Block.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'USB', 'Block untrusted and unsigned processes that run from USB', 'Medium', ['T1091'], 1, [1, 6], S, 'Low',
     'Files can still be copied from USB; only execution is blocked.'),
    # Sources of ASR-RANSOM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Cloud protection needed; unknown harmless files blocked until they gain reputation. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    ('c1db55ab-c21a-4637-bb3f-a12568109d35', 'RANSOM', 'Use advanced protection against ransomware', 'High', ['T1486'], 1, [1, 6], S, 'Medium',
     'Requires cloud-delivered protection. May temporarily block benign unknown files.'),
    # Sources of ASR-SAFEMODE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - bcdedit; Safe Mode reachable from WinRE. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: msconfig is blocked. The page names bcdedit and bootcfg only.
    ('33ddedf1-c6e0-47cb-833e-de6133960387', 'SAFEMODE', 'Block rebooting machine in Safe Mode', 'Medium', ['T1688'], 1, [1, 6], S, 'Low',
     'Ransomware reboots into Safe Mode to run with AV off. Safe Mode stays reachable from WinRE.'),
    # Sources of ASR-COPIEDTOOLS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Heuristics can block legitimate programs. Also copies signed by Microsoft or another trusted vendor, when they run
    #   outside System32 or SysWOW64.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    ('c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', 'COPIEDTOOLS', 'Block use of copied or impersonated system tools', 'Medium', ['T1036.003'], 2, [1, 2, 6], S, 'Medium',
     'Heuristic rule that can block legitimate third-party executables, so the recommended mode here is audit (2).'),
    # Sources of ASR-PREVALENCE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - GUID, first Windows version, any edition, modes 0/1/2/5/6, not configured by default. Agree with the tables.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference ;
    #   https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview]
    # - Needs cloud protection. As stated.
    #   [https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference]
    # - no source found: High false-positive rate on developer software. No source; the overview only says generally to test
    #   in Audit first.
    ('01443614-cd74-433a-b99e-2ecdc07bfc25', 'PREVALENCE', 'Block executable files unless they meet a prevalence, age, or trusted list criterion', 'Medium', ['T1204.002'], 2, [1, 2, 6], S, 'High',
     'Requires cloud-delivered protection. High false-positive rate on developer and line-of-business software, so the recommended mode here is audit (2).'),
]
# The first Windows 10 version each rule works on, from the table of supported operating systems in the ASR rules
# reference (read 2026-12-04). 1709 is build 16299, 1803 is 17134, 1809 is 17763, 1903 is 18362. A rule set on an
# older build is stored and does nothing, so the check does not apply there.
ASR_FIRST_BUILD = {
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 17134, 'e6db77e5-3df2-4cf1-b95a-636979351e5b': 18362, '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c': 17763,
    '01443614-cd74-433a-b99e-2ecdc07bfc25': 17134, 'd1e49aac-8f56-4280-b9ba-993a6d77406c': 17134, 'c1db55ab-c21a-4637-bb3f-a12568109d35': 17134,
}
ASR_GUIDS = {r[0].lower(): r[1] for r in ASR_RULES}
for guid, short, name, sevr, att, rec, ok, prof, imp, note in ASR_RULES:
    chk('ASR-' + short, 'ASR', 'ASR: ' + name, sevr, att,
        'Attack surface reduction rule "%s" (GUID %s).' % (name, guid),
        {1: 'Block (1)', 2: 'Audit (2)'}[rec], 'Not configured (off)', imp, note, prof,
        targets=[asr(guid, rec, ok)], applies={'defender': True, 'minBuild': ASR_FIRST_BUILD.get(guid, 16299)},
        basis='VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn',
        refs=[R_ASR, R_ASRCFG])

# =========================================================== FW
PROFILES = ['Domain', 'Private', 'Public']
# Sources of FW-ENABLED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - On by default for all profiles. Same.
#   [https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile; query on the test PC (Windows 11
#   Enterprise 26H2, 26300.10251)]
chk('FW-ENABLED', 'FW', 'Windows Firewall on for all profiles', 'Critical', ['T1686.003'],
    'A disabled firewall profile exposes every listening service (SMB, RPC, RDP, third-party agents) to the local network. Turning the firewall off is a common pre-ransomware step.',
    'Enabled = True on Domain, Private and Public', 'On (not configured = on)', 'Low', 'No breakage for outbound traffic. Inbound allow rules still apply.', E,
    targets=[fw(p, 'Enabled', 'True', cmp='in', ok=['True']) for p in PROFILES], toggle='Firewall on (all profiles)', applies=WINFW,
    basis='INFERENCE: Get-NetFirewallProfile ActiveStore values')
# Sources of FW-INBOUND, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Block by default. Same. [https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile; query on
#   the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('FW-INBOUND', 'FW', 'Firewall blocks unsolicited inbound by default', 'High', ['T1686.003', 'T1021'],
    'With the default inbound action set to Allow, the firewall stops filtering inbound connections that no rule covers.',
    'DefaultInboundAction = Block on all profiles', 'Block (not configured = block)', 'Low', 'No breakage unless a service relied on the permissive default.', E,
    targets=[fw(p, 'DefaultInboundAction', 'Block', cmp='in', ok=['Block']) for p in PROFILES], applies=WINFW,
    basis='INFERENCE: Get-NetFirewallProfile ActiveStore values')
# Sources of FW-LOGDROP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off, 4096 KB, up to 32767 KB. Same.
#   [https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile]
# - no source found: Another default size. The CSP gives 1024 KB; the pages differ.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp]
chk('FW-LOGDROP', 'FW', 'Firewall logs dropped packets', 'Low', ['T1046'],
    'Dropped-packet logs show internal scanning and lateral-movement attempts that never reached a service, which is evidence that otherwise doesn\'t exist.',
    'LogBlocked = True, LogMaxSizeKilobytes >= 16384 on all profiles', 'Logging off, 4 MB', 'Low', 'Writes %SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log.', E,
    targets=[fw(p, 'LogBlocked', 'True', cmp='in', ok=['True']) for p in PROFILES] +
            [fw(p, 'LogMaxSizeKilobytes', 16384, cmp='ge') for p in PROFILES], applies=WINFW,
    basis='INFERENCE: CIS Windows benchmark firewall logging recommendations')
# Sources of FW-RULES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - no source found: Default: built-in rule groups only. 120 active inbound allow rules, 96 with a group that is an @
#   resource, 24 with a plain group name, none without a group. This is not a fresh install, so it does not prove the default.
#   [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# - Apps and installers add rules themselves. Same.
#   [https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules]
# FW-RULES, 1.35.0 (R-528): what a fresh Windows holds could not be proven here: of 120 active inbound allow rules on
# the test PC, 96 have a group that is an @ resource, 24 a plain name (apps of the Store), none no group.
chk('FW-RULES', 'FW', 'No risky non-default inbound allow rules', 'Medium', ['T1686.003', 'T1021'],
    'Third-party or hand-made inbound allow rules (especially for programs in user-writable folders, or open to Any on the Public profile) punch holes that attackers use for C2 listeners and lateral movement.',
    'Inbound allow rules limited to known applications and scoped addresses.', 'Built-in rule groups only', 'None',
    'Review the Firewall rules list on the Running & Persistence tab.', N, eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: NetSecurity cmdlets (Get-NetFirewallRule plus filters); a rule is non-built-in when its Group is not an indirect @resource string')

# =========================================================== NET
# Sources of NET-SMB1SRV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableSMB1Protocol False = SMB 1 server off. Set-SmbServerConfiguration -EnableSMB1Protocol $false turns the server side
#   off.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3]
# - Off on clean installs since Windows 10 1709. the SMB 1 server is not in clean installs from 1709.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows]
# - Value on a clean current build. EnableSMB1Protocol is False. [query on the test PC (Windows 11 Enterprise 26H2,
#   26300.10251)]
chk('NET-SMB1SRV', 'NET', 'SMBv1 server protocol disabled', 'Critical', ['T1210'],
    'SMBv1 is the transport for EternalBlue-class wormable exploits (WannaCry, NotPetya) and offers no pre-auth integrity.',
    'EnableSMB1Protocol = False', 'Disabled on clean installs since Windows 10 1709', 'Low', 'Breaks only very old devices (XP-era NAS, old scanners).', E,
    targets=[smb('Server', 'EnableSMB1Protocol', False, def_=False)], toggle='SMBv1 off', admin=True,
    basis='VERIFIED: SMB security hardening', refs=[R_SMBHARD])
# Sources of NET-SMB1FEAT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Feature name SMB1Protocol. SMB1Protocol with -Client, -Server and -Deprecation exists, disabled.
#   [C:\Windows\servicing\Packages (.mum) and Win32_OptionalFeature]
# - was wrong in 1.34.0: Not installed on clean installs. Windows 10 Home, and Pro 1709 and 1803, still get the client part in
#   a clean install; it removes itself after 15 days without use. Windows 11 and Pro from 1809 have neither part.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows]
# NET-SMB1FEAT, 1.35.0 (R-528): a clean installation of Windows 10 Home, and of Pro 1709 and 1803, still gets the
# client part, which removes itself after 15 days without use (SMBv1 is not installed by default, Microsoft Learn).
chk('NET-SMB1FEAT', 'NET', 'SMB 1.0/CIFS optional feature removed', 'High', ['T1210'],
    'Removing the SMB1 feature takes the SMBv1 client and server binaries out of play entirely.',
    'Feature SMB1Protocol disabled', 'Not installed on Windows 11, nor on Windows 10 Pro from 1809, Enterprise and Education; on Windows 10 Home the client part is installed and removes itself after 15 days without use', 'Low', 'Requires restart.', E,
    targets=[feat('SMB1Protocol')], admin=True, reboot=True, basis='VERIFIED: SMB security hardening', refs=[R_SMBHARD])
# Sources of NET-SMBSIGNSRV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Required on 24H2+ Pro, Enterprise, Education; not on Home. 24H2 requires inbound and outbound signing on these editions,
#   Home neither. [https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing]
# - Value on 26H2 Enterprise. RequireSecuritySignature True for server and client. [query on the test PC (Windows 11
#   Enterprise 26H2, 26300.10251)]
chk('NET-SMBSIGNSRV', 'NET', 'SMB server requires signing', 'High', ['T1557.001'],
    'Without required signing, relayed NTLM authentication can be replayed against this host\'s SMB server (ntlmrelayx-style attacks).',
    'RequireSecuritySignature = True (server)', 'Required on 24H2+ Pro/Enterprise/Education; not required on Home or older builds', 'Low',
    'Minor throughput cost. Very old clients that cannot sign fail to connect.', E,
    targets=[smb('Server', 'RequireSecuritySignature', True, def_=False,
                 defRules=[{'minBuild': 26100, 'notFamilies': ['Home'], 'def': True}])],
    toggle='SMB signing required', admin=True, basis='VERIFIED: Control SMB signing behavior (24H2 Ent/Pro/Edu require inbound and outbound)',
    refs=[R_SMBSIGN, R_SMBHARD])
# Sources of NET-SMBSIGNCLI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default from 24H2. outbound signing required on Enterprise, Pro and Education, not Home.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing]
# - Guest-only and unsigned NAS shares stop. required signing also switches guest access off; errors 0xc000a000 and
#   0x80070035. [https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing]
chk('NET-SMBSIGNCLI', 'NET', 'SMB client requires signing', 'High', ['T1557.001'],
    'Client-side signing stops a rogue or relaying SMB server from tampering with sessions this host opens.',
    'RequireSecuritySignature = True (client)', 'Required on 24H2+ Pro/Enterprise/Education', 'Medium',
    'Third-party NAS devices without signing support (or with guest-only shares) stop working.', S,
    targets=[smb('Client', 'RequireSecuritySignature', True, def_=False,
                 defRules=[{'minBuild': 26100, 'notFamilies': ['Home'], 'def': True}])],
    admin=True, basis='VERIFIED: Control SMB signing behavior', refs=[R_SMBSIGN])
# Sources of NET-SMBGUEST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowInsecureGuestAuth 0 blocks. policy "Enable insecure guest logons", 1 on, 0 off.
#   [C:\Windows\PolicyDefinitions\LanmanWorkstation.admx]
# - Enterprise and Education block since 1709. blocked by default on Enterprise, Education and Pro for Workstations since
#   1709; Home and Pro of Windows 10 allow it.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3]
# - Pro blocks from 24H2, Home still allows. Windows 11 Pro no longer allows guest logons, like Enterprise, Education and Pro
#   for Workstations. [https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening]
# - was wrong in 1.34.0: effRules treat every Professional* edition below 26100 as allowing guest. Pro for Workstations is on
#   the list of editions that block since 1709.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3]
# NET-SMBGUEST, finding of 1.35.0 (R-467): Pro for Workstations blocks guest logons since Windows 10 1709, as Enterprise does
# (SMB page on insecure guest logons), and counts as Pro here, so before 24H2 it failed without a reason. Its EditionID is
# read in Get-PlSmbGuestLocal: a family of its own would touch every other check that asks for Pro.
chk('NET-SMBGUEST', 'NET', 'SMB insecure guest logons blocked', 'Medium', ['T1557', 'T1105'],
    'Guest fallback lets the client connect to a rogue SMB server with no authentication, so a man-in-the-middle can serve malicious files.',
    'AllowInsecureGuestAuth = 0', 'Blocked on Enterprise, Education and Pro for Workstations, and on Pro from 24H2; still allowed on Home', 'Medium',
    'Guest-only NAS shares stop working; configure an account on the NAS instead.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'AllowInsecureGuestAuth', 0, eff=0, unsetFn='Get-PlSmbGuestLocal',
                 effRules=[{'maxBuild': 16298, 'eff': 1}, {'families': ['Home'], 'eff': 1}, {'families': ['Pro'], 'maxBuild': 26099, 'eff': 1}])],
    basis='VERIFIED: SMB insecure guest auth defaults (Enterprise and Education off from Windows 10 1709; Pro off from 24H2; Home still on), and that Set-SmbClientConfiguration -EnableInsecureGuestLogons turns them on without the policy', refs=[R_SMBGUEST, R_SMBHARD])
# Sources of NET-NULLSESS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - RestrictNullSessAccess 1 is the default. [2009] default Enabled. [C:\Windows\System32\wsecedit.dll (string table, policy
#   explanations)]
# - Default 1. restrict anonymous access to named pipes and shares, default 1.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Values on a current build. restrictnullsessaccess=1, NullSessionShares empty. [query on the test PC (Windows 11 Enterprise
#   26H2, 26300.10251)]
chk('NET-NULLSESS', 'NET', 'Anonymous (null session) access to shares and pipes restricted', 'Medium', ['T1135', 'T1087.001'],
    'Null sessions let unauthenticated users enumerate shares and named pipes.',
    'RestrictNullSessAccess = 1; NullSessionShares empty', 'Restricted', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters', 'RestrictNullSessAccess', 1, eff=1),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters', 'NullSessionShares', None, type='MultiString', cmp='empty')],
    basis='INFERENCE: CIS "Network access" security options' '. VERIFIED (1.35.0): restrict anonymous access to named pipes and shares, default 1',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])
# Sources of NET-LLMNR, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableMulticast 0 switches LLMNR off; absent = on. not configured: LLMNR is enabled on all available adapters.
#   [C:\Windows\PolicyDefinitions\DnsClient.admx/.adml]
# - same. enabled if not configured.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient]
chk('NET-LLMNR', 'NET', 'LLMNR (multicast name resolution) disabled', 'High', ['T1557.001'],
    'Any host on the segment can answer LLMNR queries. Responder-style tools poison them to capture NetNTLMv2 hashes or relay authentication. It is the most common internal-network credential capture.',
    'EnableMulticast = 0', 'Enabled (policy not configured)', 'Low', 'Only affects networks that depend on LLMNR for name resolution, which is rare where DNS works.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0, eff=1)], toggle='LLMNR off',
    basis='INFERENCE: "Turn off multicast name resolution" policy value; Microsoft is ramping LLMNR down', refs=[R_NBNS])
# Sources of NET-NBTNS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableNetbios 0 = off. choices 0 off, 1 allow, 2 off on public networks, 3 learning mode.
#   [C:\Windows\PolicyDefinitions\DnsClient.admx (DNS_Netbios)]
# - only partly so in 1.34.0: Absent behaves as 2. the policy text gives "off on public networks" as the default.
#   [C:\Windows\PolicyDefinitions\DnsClient.adml]
# - only partly so in 1.34.0: Absent behaves as 2. learning mode (3) is the default in Insider builds.
#   [https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816]
# - no source found: First build 22621. the page only says Windows Insider Preview.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient]
# NET-NBTNS, 1.35.0 (R-528): a fourth value exists: 3, learning mode, uses NetBIOS only after mDNS and LLMNR found
# nothing, and is the default of Insider builds (Microsoft Networking blog). Only 0 is off, so 3 fails as well.
chk('NET-NBTNS', 'NET', 'NetBIOS name resolution disabled in the DNS client', 'High', ['T1557.001'],
    'NBT-NS broadcast queries are the second protocol Responder poisons. Windows 11 lets the DNS client stop issuing them.',
    'EnableNetbios = 0, in the policy where one is set', 'Not set: off on public networks, used on others (as 2); 3 (only after mDNS and LLMNR) in Insider builds', 'Low', 'Legacy name resolution of devices without DNS entries stops working.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableNetbios', 0, eff=2, policy=(HK_DNSPOL, 'EnableNetbios')),
             reg(HK_DNSPOL, 'EnableNetbios', 0, eff=2, local=(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableNetbios'))],
    toggle='NetBIOS name resolution off', applies={'minBuild': 22621},
    basis='VERIFIED: Microsoft Networking blog (0 disabled, 1 allowed, 2 disabled on public networks; introduced in the Windows Insider builds of April 2022); Policy CSP ADMX_DnsClient DNS_Netbios (by default the DNS client disables NetBIOS name resolution on public networks, and it uses the local setting only while the policy is not configured; applicable OS: Windows Insider Preview only, read 2026-12-12); the value name of the policy is in DnsClient.admx; INFERENCE: first build 22621 (Windows 11 22H2), the release those Insider builds became, as neither page names a build', refs=[R_NBNS, R_DNSCLIENTCSP])
# Sources of NET-NETBT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NetbiosOptions 0 DHCP, 1 on, 2 off. the same three values; return code 0 = no restart needed, 1 = restart.
#   [https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/settcpipnetbios-method-in-class-win32-networkadapterconfiguration]
# - Read by netbt.sys. NetbiosOptions and DhcpNetbiosOptions. [C:\Windows\System32\drivers\netbt.sys (string search of the
#   file, 26300.10251)]
chk('NET-NETBT', 'NET', 'NetBIOS over TCP/IP disabled on every interface', 'Medium', ['T1557.001', 'T1046'],
    'NetBT keeps UDP 137/138 and TCP 139 open and answers name queries. Disabling it per interface removes the listener and the poisoning surface.',
    'NetbiosOptions = 2 on every Tcpip_{GUID} interface', '0 (use DHCP setting)', 'Medium',
    'Breaks name resolution and SMB browsing with legacy devices that only speak NetBIOS. New adapters added later need re-hardening.', S,
    targetsFn='Get-PlNetbiosTargets', reboot=True,
    dynAllow=[{'kind': 'Registry', 'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_\{[0-9A-Fa-f-]{36}\}$', 'name': 'NetbiosOptions'}],
    basis='INFERENCE: NetBT per-interface NetbiosOptions (0 DHCP, 1 enabled, 2 disabled)' '. VERIFIED (1.35.0): NetbiosOptions 0 DHCP, 1 on, 2 off: the same three values; return code 0 = no restart needed, 1 = restart',
    refs=['https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/settcpipnetbios-method-in-class-win32-networkadapterconfiguration'])
# Sources of NET-NODETYPE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NodeType 2 = P-node, restart needed. 1 B, 2 P, 4 M, 8 H; changes need a restart. The page was written for Windows XP.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters]
# - Still read. NodeType is there. [C:\Windows\System32\drivers\netbt.sys (string search of the file, 26300.10251)]
# - Default broadcast or hybrid. 1 without WINS, 8 with WINS configured.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters]
chk('NET-NODETYPE', 'NET', 'NetBT node type P-node (no broadcasts)', 'Low', ['T1557.001'],
    'P-node uses WINS point-to-point queries only and never broadcasts name queries that can be poisoned.',
    'NodeType = 2', 'Broadcast or hybrid (not configured)', 'Low', 'Requires restart. No effect when NetBT is disabled.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', 2, eff=None, absentStatus='Fail')], reboot=True,
    basis='INFERENCE: MS Security Guide "NetBT NodeType configuration"' '. VERIFIED (1.35.0): NodeType 2 = P-node, restart needed: 1 B, 2 P, 4 M, 8 H; changes need a restart. The page was written for Windows XP; Default broadcast or hybrid: 1 without WINS, 8 with WINS configured',
    refs=['https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters'])
# Sources of NET-MDNS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableMDNS under Dnscache\Parameters switches the resolver off. names the value; other resolvers keep running and the
#   firewall rule is preferred. [https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777]
# - was wrong in 1.34.0: There is no policy for it (check reads the local value only). policy "Configure multicast DNS (mDNS)
#   protocol": Policies\Microsoft\Windows NT\DNSClient, EnableMDNS 1/0, Windows 10 1703 and later.
#   [C:\Windows\PolicyDefinitions\DnsClient.admx (DNS_MDNS)]
# NET-MDNS, finding of 1.35.0 (R-445): Windows has a policy for this, DNS_MDNS in DnsClient.admx (Windows 10 1703 and later),
# and only the local value was read: a policy of 0 failed, and a policy of 1 could pass over a local 0.
# Decision: the pair of a policy and a local value that NET-NBTNS has; hardening writes the local value.
chk('NET-MDNS', 'NET', 'mDNS resolver disabled', 'Medium', ['T1557.001'],
    'Responder also poisons multicast DNS. Disabling the DNS client mDNS resolver stops this host from trusting mDNS answers.',
    'EnableMDNS = 0, in the policy where one is set', 'Enabled', 'Medium',
    'Breaks discovery of printers, casting targets and .local names. Microsoft prefers blocking inbound "mDNS (UDP-In)" firewall rules, because other resolvers ignore this value.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableMDNS', 0, eff=1, policy=(HK_DNSPOL, 'EnableMDNS')),
             reg(HK_DNSPOL, 'EnableMDNS', 0, eff=1, local=(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableMDNS'))], applies={'minBuild': 15063},
    basis='VERIFIED: mDNS in the Enterprise (Microsoft Networking blog: the local value EnableMDNS, and why firewall rules are preferred) and DnsClient.admx (policy DNS_MDNS, EnableMDNS 1 or 0, Windows 10 1703 and later)', refs=[R_MDNS])
# Sources of NET-WPAD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DisableWpad = 1, from 1809. the value stops WPAD in WinHTTP from Windows 10 1809.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-http-proxy-auth-features]
# - only partly so in 1.34.0: WPAD disabled. other parts are not covered: "Automatically detect settings" has to be switched
#   off too. [same page]
# - Who reads it. the only file of System32 with the name. [C:\Windows\System32\winhttp.dll (string search of the file,
#   26300.10251)]
# NET-WPAD, 1.35.0 (R-528): the value is for WinHTTP only (the title says so, the risk did not): browsers and other
# WinINet programs go on asking while "Automatically detect settings" is on (How to disable HTTP proxy features,
# Microsoft Learn). The service WinHttpAutoProxySvc must not be disabled instead (security guidelines for system
# services).
chk('NET-WPAD', 'NET', 'WinHTTP proxy auto-discovery (WPAD) disabled', 'High', ['T1557', 'T1187'],
    'An attacker who answers WPAD lookups (DNS/LLMNR/NBT-NS) can push a malicious proxy config, intercept HTTP and harvest NTLM authentication.',
    'DisableWpad = 1', 'WPAD enabled', 'Medium',
    'Networks that rely on WPAD discovery for proxy configuration must set the proxy explicitly (GPO/PAC URL). It covers WinHTTP, which services use; for browsers turn off "Automatically detect settings" in the proxy settings as well. Requires Windows 10 1809 or later.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'DisableWpad', 1, eff=0)],
    applies={'minBuild': 17763}, basis='VERIFIED: How to disable HTTP proxy features (Windows 10 1809+)', refs=[R_WPAD])
# Sources of NET-SRCROUTE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Tcpip\Parameters DisableIPSourceRouting 2 (IPv4). the stored setting of Windows: "netsh interface ipv4 show global
#   store=persistent" says drop for it, while the running setting stays DontForward until it is set or Windows restarts.
#   [test on 26300.10251; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface
#   (store: active lasts until the next boot, persistent is kept)]
# - was wrong in 1.34.0: Tcpip6\Parameters DisableIPSourceRouting 2 (IPv6). tcpipreg.sys is the only file with the name and it
#   opens Tcpip\Parameters only; tcpip.sys opens Tcpip6\Parameters but has no source routing name. [C:\Windows\System32\ and
#   drivers (string search of the file, 26300.10251)]
# - only partly so in 1.34.0: Default "Not configured". the default is DontForward: packets are received, not forwarded; Drop
#   drops them. [https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol]
# - Default on the test PC. SourceRoutingBehavior is DontForward for IPv4 and IPv6. [query on the test PC (Windows 11
#   Enterprise 26H2, 26300.10251)]
# NET-SRCROUTE, finding of 1.35.0 (R-470): with both registry values at 2 the check passed while Windows went on accepting
# such packets. Proof on 26H2: neither value changes Get-NetIPv4Protocol or Get-NetIPv6Protocol (both stay DontForward,
# which receives source-routed packets and only does not forward them), and tcpip.sys, the one file that opens the IPv6 key,
# does not hold the name of the value. Set-NetIPv6Protocol -SourceRoutingBehavior Drop works at once.
# Decision: set the protocol itself, and keep the registry values. For IPv4 the value is the setting Windows stores (R-564),
# so both rows are needed: one for now, one for after a restart. For IPv6 it is only what CIS, STIG and the MSS baseline audit.
chk('NET-SRCROUTE', 'NET', 'IP source routing disabled', 'Low', ['T1557'],
    'Source-routed packets let a sender dictate the path traffic takes back, which supports spoofing and filter evasion.',
    'Source-routed packets dropped (SourceRoutingBehavior = Drop) and DisableIPSourceRouting = 2, for IPv4 and IPv6', 'DontForward: received, not forwarded', 'Low', 'No expected breakage.', E,
    targets=[netproto('IPv4', 'SourceRoutingBehavior', 'Drop', 'DontForward'), netproto('IPv6', 'SourceRoutingBehavior', 'Drop', 'DontForward'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'DisableIPSourceRouting', 2, eff=None, absentStatus='Fail'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', 2, eff=None, absentStatus='Fail')],
    basis='VERIFIED: Set-NetIPv4Protocol and Set-NetIPv6Protocol (SourceRoutingBehavior: Forward, DontForward, the default, or Drop) and a test on Windows 11 26H2; the registry values are the MSS settings of CIS and the Microsoft Security Guide', refs=[R_NETPROTO])
# Sources of NET-ICMPREDIR, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableICMPRedirect 0, default on. IcmpRedirects, default Enabled.
#   [https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv4protocol]
# - Who reads it. EnableICMPRedirect under Tcpip\Parameters. [C:\Windows\System32\drivers\tcpipreg.sys (string search of the
#   file, 26300.10251)]
# - only partly so in 1.34.0: ICMP redirects ignored (title). IPv6 has its own IcmpRedirects, also Enabled by default.
#   [https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol]
# NET-ICMPREDIR, finding of 1.35.0 (R-470): the registry value is about IPv4 only, and IPv6 has redirects of its own, accepted
# by default (Get-NetIPv6Protocol). As for source routing, the protocol itself is set; the registry value is the setting that
# Windows stores for IPv4 (R-564, "netsh interface ipv4 show global store=persistent" on 26300.10251).
chk('NET-ICMPREDIR', 'NET', 'ICMP redirects ignored', 'Low', ['T1557'],
    'Forged ICMP redirects can override routes and steer traffic through an attacker host.',
    'Redirects ignored for IPv4 and IPv6 (IcmpRedirects = Disabled), and EnableICMPRedirect = 0', 'Accepted', 'Low', 'No expected breakage.', E,
    targets=[netproto('IPv4', 'IcmpRedirects', 'Disabled', 'Enabled'), netproto('IPv6', 'IcmpRedirects', 'Disabled', 'Enabled'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'EnableICMPRedirect', 0, eff=1)],
    basis='VERIFIED: Set-NetIPv4Protocol and Set-NetIPv6Protocol (IcmpRedirects: Enabled, the default, or Disabled); the registry value is the MSS setting of CIS and the Microsoft Security Guide', refs=[R_NETPROTO])
# Sources of NET-NAMERELEASE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NoNameReleaseOnDemand 1, default 0. DWORD, 0 by default: release requests are honoured.
#   [https://learn.microsoft.com/en-us/security-updates/securitybulletins/2000/ms00-047]
# - Still read. the name is there. [C:\Windows\System32\drivers\netbt.sys (string search of the file, 26300.10251)]
# - was wrong in 1.34.0: No expected breakage. a real name conflict can stay unresolved; Microsoft advised it for critical
#   machines, not for all. [same bulletin]
# - was wrong in 1.34.0: No restart (reboot false). changes to NetBT parameters need a restart.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters]
# NET-NAMERELEASE, finding of 1.35.0 (R-464): parameters of NetBT are read at a restart ("TCP/IP and NBT configuration
# parameters", Microsoft Learn; the page is for Windows XP, and today's netbt.sys was not tried live). Security bulletin
# MS00-047, where the value comes from, names the price: a real name conflict can stay unresolved.
chk('NET-NAMERELEASE', 'NET', 'NetBIOS name release requests ignored', 'Low', ['T1498'],
    'Unauthenticated name-release packets can knock this host off its NetBIOS name.',
    'NoNameReleaseOnDemand = 1', 'Honored', 'Low', 'A real NetBIOS name conflict on the network can stay unresolved. Restart required. Without effect where NetBIOS over TCP/IP is off (NET-NETBT).', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NoNameReleaseOnDemand', 1, eff=0)], reboot=True,
    basis='INFERENCE: MSS settings in CIS' '. VERIFIED (1.35.0): NoNameReleaseOnDemand 1, default 0: DWORD, 0 by default: release requests are honoured',
    refs=['https://learn.microsoft.com/en-us/security-updates/securitybulletins/2000/ms00-047'])
# Sources of NET-WEBCLIENT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default Manual (trigger). WebClient Manual, trigger start, stopped. [query on the test PC (Windows 11 Enterprise 26H2,
#   26300.10251)]
# - SharePoint "Open with Explorer" breaks. with the service Disabled the button does not work.
#   [https://learn.microsoft.com/en-us/troubleshoot/sharepoint/lists-and-libraries/troubleshoot-issues-using-open-with-explorer]
# - no source found: Some Office co-authoring paths break. no Microsoft page found.
chk('NET-WEBCLIENT', 'NET', 'WebClient (WebDAV) service disabled', 'Medium', ['T1187', 'T1557.001'],
    'The WebDAV client lets attackers coerce HTTP-based NTLM authentication from this host (PetitPotam/PrinterBug over WebDAV) and relay it to LDAP or AD CS. It also enables WebDAV-hosted payload delivery.',
    'WebClient start type Disabled', 'Manual (trigger start)', 'Medium', 'Breaks SharePoint "Open with Explorer", mapped WebDAV drives and some Office co-authoring paths.', S,
    targets=[svc('WebClient', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')], toggle='WebDAV client off', admin=False,
    basis='INFERENCE: WebDAV coercion research; service name WebClient' '. VERIFIED (1.35.0): SharePoint "Open with Explorer" breaks: with the service Disabled the button does not work',
    refs=['https://learn.microsoft.com/en-us/troubleshoot/sharepoint/lists-and-libraries/troubleshoot-issues-using-open-with-explorer'])
# Sources of NET-SPOOLREMOTE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value 2 = no client connections, absent = accepted. not configured or enabled accepts; disabled refuses clients and new
#   shares; the spooler needs a restart.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-printing2]
# - Local printing works on. no longer a print server, local printing goes on.
#   [https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527 (search result only)]
chk('NET-SPOOLREMOTE', 'NET', 'Print Spooler does not accept remote client connections', 'High', ['T1210', 'T1068'],
    'A workstation spooler listening for remote RPC exposes PrintNightmare-class bugs and the PrinterBug authentication-coercion primitive to the network.',
    'RegisterSpoolerRemoteRpcEndPoint = 2', 'Accepts client connections (1)', 'Low',
    'This workstation can no longer share printers. Local printing still works. Restart the Spooler service or reboot to apply.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers', 'RegisterSpoolerRemoteRpcEndPoint', 2, eff=1)],
    toggle='Spooler remote connections off', reboot=True,
    basis='INFERENCE: "Allow Print Spooler to accept client connections" policy (1 allow, 2 deny)' '. VERIFIED (1.35.0): Value 2 = no client connections, absent = accepted: not configured or enabled accepts; disabled refuses clients and new shares; the spooler needs a restart; Local printing works on: no longer a print server, local printing goes on',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-printing2', 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527'])
# The updates that made two print protections the default. Before them an unset value left the path open.
_B2021_08 = {'date': '2021-08-10', 'builds': [
    {'build': 14393, 'ubr': 4583, 'kb': 'KB5005043'}, {'build': 17763, 'ubr': 2114, 'kb': 'KB5005030'},
    {'build': 18363, 'ubr': 1734, 'kb': 'KB5005031'}, {'build': 19041, 'ubr': 1165, 'kb': 'KB5005033'},
    {'build': 19042, 'ubr': 1165, 'kb': 'KB5005033'}, {'build': 19043, 'ubr': 1165, 'kb': 'KB5005033'}]}
_B2021_09 = {'date': '2021-09-14', 'builds': [
    {'build': 14393, 'ubr': 4651, 'kb': 'KB5005573'}, {'build': 17763, 'ubr': 2183, 'kb': 'KB5005568'},
    {'build': 18363, 'ubr': 1801, 'kb': 'KB5005566'}, {'build': 19041, 'ubr': 1237, 'kb': 'KB5005565'},
    {'build': 19042, 'ubr': 1237, 'kb': 'KB5005565'}, {'build': 19043, 'ubr': 1237, 'kb': 'KB5005565'}]}
# Sources of NET-POINTPRINT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Admins only when absent, from August 10, 2021. default changed with that update; 1 or absent also overrides the other
#   Point and Print settings; no restart. [https://support.microsoft.com/help/5005652]
# - Build list. 14393.4583, 17763.2114, 18363.1734, 19041-19043.1165.
#   [https://learn.microsoft.com/en-us/windows/release-health/release-information]
chk('NET-POINTPRINT', 'NET', 'Point and Print driver installs restricted to administrators', 'High', ['T1068'],
    'Unrestricted Point and Print lets standard users install (malicious or vulnerable) printer drivers that run as SYSTEM, which is the PrintNightmare local-escalation path.',
    'RestrictDriverInstallationToAdministrators = 1; NoWarningNoElevationOnInstall and UpdatePromptSettings absent or 0', 'Admins only since the August 2021 updates', 'Low',
    'Users need an admin, or an approved print-server list, to add printers with new drivers.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 1, eff=0, effRules=[{'minUpdate': _B2021_08, 'eff': 1}]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', None, eff=0, cmp='in', ok=[0]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5005652 / KB5005010; the builds from the page of each update of August 10, 2021', refs=[R_PNP, R_PNP2])
# Sources of NET-HOSTS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default hosts file has comments only. only comment lines as shipped. [C:\Windows\System32\drivers\etc\hosts]
chk('NET-HOSTS', 'NET', 'Hosts file contains no suspicious entries', 'Medium', ['T1685', 'T1565.001'],
    'Malware edits the hosts file to block AV/EDR update and telemetry endpoints, or to redirect banking and login domains.',
    'No active entries, or only documented internal mappings', 'Comments only', 'None', 'Read-only. Entries are listed on the Running & Persistence tab.', N,
    eval_='Test-PlHostsFile', basis='INFERENCE: %SystemRoot%\\System32\\drivers\\etc\\hosts')
# Sources of NET-PROXY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default is direct, read-only review. no proxy set; nothing is written. [query on the test PC (Windows 11 Enterprise 26H2,
#   26300.10251)]
chk('NET-PROXY', 'NET', 'System and user proxy configuration (review)', 'Low', ['T1090', 'T1557'],
    'An unexpected proxy or PAC URL routes web traffic through an interception point. Attackers and adware set them silently.',
    'Proxy settings match your organization\'s design', 'Direct connection', 'None', 'Read-only.', N,
    eval_='Test-PlProxy', info=True, basis='INFERENCE: WinINet Internet Settings and WinHttpSettings blob')
# Sources of NET-MSMQ, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Not installed by default. feature MSMQ-Server disabled, service absent. [query on the test PC (Windows 11 Enterprise 26H2,
#   26300.10251)]
# - only partly so in 1.34.0: CVE-2023-21554 / port 1801. a sister CVE: only a PC with the Message Queuing service, TCP 1801,
#   is open to attack. The page of 21554 itself could not be read.
#   [https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-32057 (search result only)]
chk('NET-MSMQ', 'NET', 'Message Queuing (MSMQ) not running', 'Medium', ['T1210'],
    'MSMQ listens on TCP 1801 and has had critical pre-auth RCE (CVE-2023-21554 "QueueJumper"). It is rarely needed on workstations.',
    'MSMQ service absent or disabled', 'Not installed', 'Medium', 'Applications that use MSMQ stop working.', S,
    targets=[svc('MSMQ', 'Disabled', 'Stopped', okStart=['Disabled'])], basis='INFERENCE: MSMQ service name')
# Sources of NET-IIS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Not installed by default. feature IIS-WebServerRole disabled, W3SVC absent. [query on the test PC (Windows 11 Enterprise
#   26H2, 26300.10251)]
chk('NET-IIS', 'NET', 'IIS web server not running on this workstation', 'Medium', ['T1190', 'T1505.003'],
    'A web server on a workstation is non-default attack surface and a common web-shell host.',
    'W3SVC absent or disabled', 'Not installed', 'Medium', 'Breaks locally hosted web apps.', S,
    targets=[svc('W3SVC', 'Disabled', 'Stopped', okStart=['Disabled'])], basis='INFERENCE: IIS service name W3SVC')
# Sources of NET-LEGACYFEAT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Feature names and default off. TelnetClient, TFTP, SimpleTCP exist, disabled; on 26H2 their content is a capability,
#   absent by default. [C:\Windows\servicing\Packages (.mum) and Win32_OptionalFeature]
chk('NET-LEGACYFEAT', 'NET', 'Legacy network clients not installed (Telnet, TFTP, Simple TCP/IP)', 'Low', ['T1105', 'T1048'],
    'Telnet and TFTP clients are cleartext transfer tools used to stage payloads and exfiltrate data. Simple TCP/IP services open legacy listeners.',
    'TelnetClient, TFTP, SimpleTCP features disabled', 'Not installed', 'Low', 'No impact unless someone uses these tools.', E,
    targets=[feat('TelnetClient'), feat('TFTP'), feat('SimpleTCP')], admin=True,
    basis='INFERENCE: Windows optional feature names')
# Sources of NET-LPRFEAT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Feature names and default off. both names exist, disabled. [C:\Windows\servicing\Packages (.mum) and
#   Win32_OptionalFeature]
# - Deprecated. LPR/LPD deprecated. [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features]
chk('NET-LPRFEAT', 'NET', 'Line printer (LPR and LPD) components not installed', 'Low', ['T1210'],
    'The LPD print service listens on TCP 515 and the LPR port monitor prints to such listeners, both without authentication or encryption. Microsoft lists them as deprecated.',
    'LPD Print Service and LPR Port Monitor features disabled', 'Not installed', 'Low', 'Printing to or from UNIX-style LPR queues stops.', N,
    targets=[feat('Printing-Foundation-LPDPrintService'), feat('Printing-Foundation-LPRPortMonitor')], admin=True,
    basis='VERIFIED: Windows deprecated features list (line printer daemon protocol); INFERENCE: Windows optional feature names',
    refs=['https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'])
# Sources of NET-SNMPFEAT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Capability SNMP.Client~~~~0.0.1.0, from 1809, not preinstalled. same name and build.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/features-on-demand-non-language-fod]
# - no source found: Feature name SNMP on 1803 and older. no page found and no such build here.
chk('NET-SNMPFEAT', 'NET', 'SNMP service not installed', 'Low', ['T1602.001', 'T1040'],
    'The Windows SNMP service answers SNMP v1 and v2c, whose community strings cross the network in clear text and often stay at their defaults. It exposes the configuration of the PC to anyone who can reach it.',
    'SNMP capability, or on Windows 10 1803 and older the SNMP feature, not installed', 'Not installed', 'Low', 'Monitoring systems that poll this PC over SNMP no longer get answers.', N,
    targets=[feat('SNMP.Client~~~~0.0.1.0'), feat('SNMP')], admin=True,
    basis='INFERENCE: Windows capability name, and the name of the optional feature it replaced in Windows 10 1809; SNMP v1 and v2c send community strings unencrypted' '. VERIFIED (1.35.0): Capability SNMP.Client~~~~0.0.1.0, from 1809, not preinstalled: same name and build',
    refs=['https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/features-on-demand-non-language-fod'])
# Sources of NET-TLSLEGACY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Enabled 0 disables. Enabled = 0 alone puts the protocol in the Disabled state.
#   [https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings]
# - only partly so in 1.34.0: DisabledByDefault 1 is needed as well. documents both values; the Schannel page does not ask for
#   the second. [https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls]
# - only partly so in 1.34.0: On by default on in-market Windows 11. Enabled for Windows 10 to 22H2 and Windows 11 21H2 to
#   24H2; 25H2, 26H1 and 26H2 are not in the table.
#   [https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-]
# - Schannel event 36871. event 36871, internal error state 10013; off by default only in Insider builds, rollout delayed
#   (June 2024).
#   [https://techcommunity.microsoft.com/blog/windows-itpro-blog/tls-1-0-and-tls-1-1-soon-to-be-disabled-in-windows/3887947]
# - was wrong in 1.34.0: The 26H2 baseline drops TLS 1.1. that is the Internet Explorer policy "Turn off encryption support"
#   (WinINet), not Schannel.
#   [https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382]
# NET-TLSLEGACY, finding of 1.35.0 (R-469): Enabled = 0 alone switches a protocol off (Schannel page); DisabledByDefault only
# says what a program gets that does not ask. A PC with Enabled = 0 and no DisabledByDefault was safe and failed. Hardening
# still writes both, as the .NET page asks for. The 26H2 baseline that was named here is about WinINet (Turn off encryption
# support, MSB-10815), not about Schannel. INFERENCE: on by default in 25H2 to 26H2, as the table of Microsoft ends with 24H2.
chk('NET-TLSLEGACY', 'NET', 'TLS 1.0 and TLS 1.1 disabled (client and server)', 'Medium', ['T1557', 'T1040'],
    'Legacy TLS versions allow downgrade and weak-cipher attacks. Microsoft has deprecated them.',
    'Enabled = 0 for TLS 1.0/1.1 Client and Server (hardening writes DisabledByDefault = 1 as well)', 'Enabled on in-market Windows 11 builds', 'Medium',
    'Old applications, devices and SQL/ODBC drivers that only speak TLS 1.0/1.1 fail (Schannel event 36871). Restart required.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\%s\%s' % (v, s), n, val, eff=dv, **more)
             for v in ('TLS 1.0', 'TLS 1.1') for s in ('Client', 'Server')
             for n, val, dv, more in (('Enabled', 0, 1, {}), ('DisabledByDefault', 1, 0, {'unsetFn': 'Get-PlProtocolOff'}))],
    reboot=True, basis='VERIFIED: TLS 1.0 and TLS 1.1 deprecation in Windows (registry locations; in-market builds still enabled) and Transport Layer Security registry settings (Enabled = 0 switches a version off)',
    refs=[R_TLS, R_TLSBLOG])
# Sources of NET-SSL3, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - SSL 2.0 gone, SSL 3.0 off by default. SSL 2.0 not supported and SSL 3.0 disabled from 1607.
#   [https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-]
chk('NET-SSL3', 'NET', 'SSL 2.0 and SSL 3.0 disabled', 'Low', ['T1557'],
    'SSL 3.0 is vulnerable to POODLE. Both protocols should stay disabled.',
    'Enabled = 0 for SSL 2.0/3.0 Client and Server', 'Disabled on current Windows', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\%s\%s' % (v, s), 'Enabled', 0, eff=0)
             for v in ('SSL 2.0', 'SSL 3.0') for s in ('Client', 'Server')],
    reboot=True, basis='INFERENCE: Schannel protocol registry layout (same as TLS keys)', refs=[R_TLS])
# Sources of NET-NTLMV2, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Levels 0-5, 5 = NTLMv2 only, refuse LM and NTLM. same six choices. [C:\Windows\INF\sceregvl.inf]
# - Absent behaves as 3. default 3.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Refuses LM and NTLMv1 as a server, on a workstation too. levels 4 and 5 act where the account is checked: any PC for its
#   own local accounts, the domain controller for domain accounts.
#   [https://learn.microsoft.com/en-us/previous-versions/technet-magazine/cc160954(v=msdn.10)]
# - only partly so in 1.34.0: No restart. no restart needed; another Microsoft article (KB5021989, search result) says
#   restart.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level]
chk('NET-NTLMV2', 'NET', 'LAN Manager authentication: NTLMv2 only, refuse LM and NTLM', 'High', ['T1557.001', 'T1110.002'],
    'LM/NTLMv1 responses can be cracked or relayed trivially. Level 5 makes this host send NTLMv2 only and refuse LM/NTLMv1 when acting as a server. NTLMv1 is removed from 24H2+, but the policy still governs older peers.',
    'LmCompatibilityLevel = 5', 'Not defined (behaves as 3: send NTLMv2 only)', 'Low', 'Breaks only devices that require LM/NTLMv1.', E,
    targets=[reg(HK_LSA, 'LmCompatibilityLevel', 5, eff=3)],
    basis='VERIFIED: removed features list (NTLMv1 removed from Windows 11 24H2); INFERENCE: Microsoft guidance and baselines set LmCompatibilityLevel 5', refs=[R_REMOVED])
# Sources of NET-NTLMSEC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 537395200 = NTLMv2 session + 128-bit; default 536870912. 524288 + 536870912. [C:\Windows\INF\sceregvl.inf]
# - Default. default 536870912 for client and server.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Value here. both 536870912. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('NET-NTLMSEC', 'NET', 'NTLM SSP minimum session security: NTLMv2 + 128-bit', 'Medium', ['T1557.001'],
    'Requiring NTLMv2 session security and 128-bit encryption prevents downgrade of NTLM-based sessions.',
    'NTLMMinClientSec and NTLMMinServerSec = 537395200, or with more requirements set', '536870912 (128-bit only)', 'Low', 'Breaks only very old clients.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'NTLMMinClientSec', 537395200, eff=536870912, cmp='bits'),
             reg(HK_LSA + r'\MSV1_0', 'NTLMMinServerSec', 537395200, eff=536870912, cmp='bits')],
    basis='INFERENCE: CIS "Network security: Minimum session security for NTLM SSP"' '. VERIFIED (1.35.0): default 536870912 for client and server',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])
# Sources of NET-NTLMAUDIT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AuditReceivingNTLMTraffic 2 = all accounts, default 0. 0 off, 1 domain accounts, 2 all accounts.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - no source found: RestrictSendingNTLMTraffic 1 = audit. choices Allow all, Audit all, Deny all, without numbers.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers]
# - only partly so in 1.34.0: same. its table labels 1 "Deny all domain accounts" and 2 "Deny all accounts", against its own
#   text (Allow, Audit, Deny).
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# NET-NTLMAUDIT, 1.35.0 (R-528): that 1 is "Audit all" for outgoing traffic follows from the order of the three
# choices of the policy (Allow all, Audit all, Deny all); the only page with numbers, the Policy CSP, contradicts
# itself. 2 blocks outgoing NTLM and is recorded as well, so it passes: the text says so now.
chk('NET-NTLMAUDIT', 'NET', 'NTLM usage auditing enabled', 'Low', ['T1557.001', 'T1550.002'],
    'Auditing incoming and outgoing NTLM gives you an inventory of NTLM dependencies before you restrict it, and catches relay and pass-the-hash attempts.',
    'AuditReceivingNTLMTraffic = 2; RestrictSendingNTLMTraffic = 1 (audit), or 2 (blocks outgoing NTLM)', 'Not configured', 'Low', 'Audit only; events go to the NTLM operational log.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'AuditReceivingNTLMTraffic', 2, eff=0),
             reg(HK_LSA + r'\MSV1_0', 'RestrictSendingNTLMTraffic', 1, eff=0, cmp='in', ok=[1, 2])],
    basis='INFERENCE: CIS NTLM auditing settings, and that 1 is the second of the three choices, Audit all', refs=[R_BASE25])
# Sources of NET-ANON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Defaults 1, 0, 0. SAM accounts 1, SAM accounts and shares 0, Everyone includes anonymous 0.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Values here. restrictanonymoussam=1, restrictanonymous=0, everyoneincludesanonymous=0. [query on the test PC (Windows 11
#   Enterprise 26H2, 26300.10251)]
chk('NET-ANON', 'NET', 'Anonymous SAM account and share enumeration blocked', 'Medium', ['T1087.001', 'T1135'],
    'Anonymous enumeration hands an unauthenticated attacker the list of local accounts and shares.',
    'RestrictAnonymousSAM = 1, RestrictAnonymous = 1, EveryoneIncludesAnonymous = 0', 'SAM restricted; shares not restricted', 'Low',
    'Very old applications that browse anonymously may fail.', E,
    targets=[reg(HK_LSA, 'RestrictAnonymousSAM', 1, eff=1), reg(HK_LSA, 'RestrictAnonymous', 1, eff=0, cmp='in', ok=[1, 2]),
             reg(HK_LSA, 'EveryoneIncludesAnonymous', 0, eff=0)],
    basis='INFERENCE: CIS "Network access" security options' '. VERIFIED (1.35.0): Defaults 1, 0, 0: SAM accounts 1, SAM accounts and shares 0, Everyone includes anonymous 0',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])
# Sources of NET-REMOTESAM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default since 1607 is administrators only. O:SYG:SYD:(A;;RC;;;BA), REG_SZ, no restart.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-restrict-clients-allowed-to-make-remote-sam-calls]
# - Built-in string. O:SYG:SYD:(A;;RC;;;BA). [C:\Windows\System32\samsrv.dll (string search of the file, 26300.10251)]
# - was wrong in 1.34.0: Compared as equal text with O:BAG:BAD:(A;;RC;;;BA). any other spelling fails. [src\30_providers.ps1
#   (cmp eq)]
# NET-REMOTESAM, finding of 1.35.0 (R-468): the default that Microsoft documents, written out, is O:SYG:SYD:(A;;RC;;;BA). It
# lets in the same accounts as the text of the baseline and failed, as the two were compared letter by letter. And with
# RestrictRemoteSamAuditOnlyMode = 1 Windows only records what it would refuse (same page), which passed.
chk('NET-REMOTESAM', 'NET', 'Remote SAM calls restricted to Administrators', 'Low', ['T1087.001', 'T1087.002'],
    'Restricting remote SAM-R calls stops domain users from enumerating local accounts and group memberships (BloodHound-style collection).',
    'RestrictRemoteSAM = O:BAG:BAD:(A;;RC;;;BA), or the default written out, and not in audit-only mode', 'Equivalent behavior by default since Windows 10 1607', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'RestrictRemoteSAM', 'O:BAG:BAD:(A;;RC;;;BA)', type='String', eff='O:SYG:SYD:(A;;RC;;;BA)', cmp='in', ok=['O:BAG:BAD:(A;;RC;;;BA)', 'O:SYG:SYD:(A;;RC;;;BA)']),
             reg(HK_LSA, 'RestrictRemoteSamAuditOnlyMode', 0, eff=0)],
    basis='VERIFIED: Network access: Restrict clients allowed to make remote calls to SAM (Microsoft Learn: the default since Windows 10 1607, the audit-only mode); the baselines set O:BAG:BAD:(A;;RC;;;BA)', refs=[R_REMOTESAM])
# Sources of NET-SHARES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default shares ADMIN$, C$, IPC$. created by Windows by default.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing]
chk('NET-SHARES', 'NET', 'No unexpected shares or Everyone-writable shares', 'Medium', ['T1135', 'T1039', 'T1021.002'],
    'Shares beyond the defaults (ADMIN$, C$, IPC$, print$), especially writable by Everyone, expose data and give ransomware a lateral write path.',
    'Only default administrative shares', 'ADMIN$, C$ (per drive), IPC$', 'None', 'Read-only. Shares are listed on the Running & Persistence tab.', N,
    eval_='Test-PlInventoryFinding', stage='Post', basis='INFERENCE: Get-SmbShare / Get-SmbShareAccess' '. VERIFIED (1.35.0): Default shares ADMIN$, C$, IPC$: created by Windows by default',
    refs=['https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing'])
# Sources of NET-ADMINSHARES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AutoShareWks 0, absent = created. DWORD, 0 = no shares.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing]
# - only partly so in 1.34.0: Restart. a restart of the Server service is enough; IPC$ stays.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/remove-administrative-shares]
chk('NET-ADMINSHARES', 'NET', 'Automatic administrative shares disabled', 'Medium', ['T1021.002', 'T1570'],
    'C$ and ADMIN$ give any local administrator credential remote file system access, which PsExec-style lateral movement and ransomware deployment use.',
    'AutoShareWks = 0', 'Created automatically', 'High',
    'Breaks remote management tools that depend on admin shares (SCCM, PsExec, many RMMs, remote deployment). Use only on standalone or tightly managed hosts.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'AutoShareWks', 0, eff=1)], reboot=True,
    basis='INFERENCE: LanmanServer AutoShareWks' '. VERIFIED (1.35.0): AutoShareWks 0, absent = created: DWORD, 0 = no shares',
    refs=['https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing'])
# Sources of NET-LDAPSIGN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 = negotiate, the default. 0 none, 1 negotiate, 2 require. [C:\Windows\INF\sceregvl.inf]
# - Default 1. default 1.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Value here. ldapclientintegrity=1. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('NET-LDAPSIGN', 'NET', 'LDAP client signing at least negotiated', 'Low', ['T1557'],
    'Unsigned LDAP binds from this client can be tampered with or relayed.',
    'LDAPClientIntegrity >= 1', 'Negotiate signing (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 1, eff=1, cmp='ge')], applies=DOMAIN,
    basis='INFERENCE: CIS "Network security: LDAP client signing requirements"' '. VERIFIED (1.35.0): default 1',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])
# NET-LDAPSEAL (1.35.0, R-545): signing alone leaves the directory traffic readable. Windows 11 24H2 brought the setting
# "Network security: LDAP client encryption requirements". Source: the security editor of Windows itself names value and data
# (SecEdit\Reg Values, LDAPClientConfidentiality: 0 none, 1 negotiate, 2 require), and a new 26H2 holds 1. No Microsoft page
# names the value, so the basis says INFERENCE. Decision: only 0 fails; 2 breaks servers without encryption.
chk('NET-LDAPSEAL', 'NET', 'LDAP client encryption at least negotiated', 'Low', ['T1557', 'T1040'],
    'Without encryption, what this PC asks the domain controller and what comes back can be read on the network, even where it is signed.',
    'LDAPClientConfidentiality >= 1', 'Negotiate encryption (1) on Windows 11 24H2 and later', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientConfidentiality', 1, eff=1, cmp='ge')], applies={'domainJoined': True, 'minBuild': 26100},
    basis='INFERENCE: the security editor of Windows 11 26H2 (SecEdit, Reg Values) names the value and its data 0, 1 and 2; a new installation holds 1', refs=['https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing'])
# NET-SAMRPWCHANGE (1.35.0, R-552). Source: sam.admx (1 block all, 2 only the strong method, 3 allow all; not configured is 1
# on a member computer, 2 on a domain controller). Its first client release is not documented; What is new in Windows Server
# 2025 describes it, so it is asked for from the same code base on (26100). Decision: 3 alone is a finding.
chk('NET-SAMRPWCHANGE', 'NET', 'Password changes over old remote methods stay blocked', 'Low', ['T1098', 'T1110'],
    'The old remote methods for changing a password use weak encryption, so whoever records the exchange can work out the new password.',
    'SamrChangeUserPasswordApiPolicy = 1 or 2', 'All blocked on a PC (1)', 'Low', 'Old tools that change the password of a local account over the network stop working.', E,
    targets=[reg(HK_POL_SYS + r'\SAM', 'SamrChangeUserPasswordApiPolicy', 1, eff=1, cmp='in', ok=[1, 2])], applies={'minBuild': 26100},
    basis='VERIFIED: sam.admx (values and default), What is new in Windows Server 2025; INFERENCE: the first Windows 11 release that reads it (24H2)', refs=['https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025'])
# NET-REVOCATION (1.35.0, R-553). Sources: Kerberos.admx (NoRevocationCheck 1 skips the check, "should only be used in
# troubleshooting") and LanmanWorkstation.admx (IgnoreRevocationOfflineErrors 1 goes on when the revocation server cannot be
# reached). Decision: only the relaxing value 1 fails. The SMB value set to 0 would be stricter than Windows ("may ignore")
# and cuts connections while a revocation server is down, so it is not asked for.
chk('NET-REVOCATION', 'NET', 'Revoked server certificates are not ignored', 'Low', ['T1557'],
    'With the check switched off, a server that shows a stolen and revoked certificate is trusted with the sign-in (KDC proxy) or with files (SMB over QUIC).',
    'NoRevocationCheck and IgnoreRevocationOfflineErrors absent or 0', 'Both absent', 'Low', 'Connections through a KDC proxy fail while its certificate cannot be checked, which is the purpose.', E,
    targets=[reg(HK_POL_SYS + r'\Kerberos\Parameters', 'NoRevocationCheck', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'IgnoreRevocationOfflineErrors', 0, eff=0)],
    basis='VERIFIED: Kerberos.admx (KdcProxyDisableServerRevocationCheck) and LanmanWorkstation.admx (Pol_IgnoreRevocationOfflineErrors) of Windows 11 26H2')
# NET-CERTAUTOUPDATE (1.35.0, R-541). Sources: Configure trusted roots and disallowed certificates (both values, absent is
# on) and the MSRC post of October 2026 on the eMudhra authorities, which Windows blocked through these lists. Decision: Fail on
# 1 and on 0 also where RootDirUrl names a server of its own: that page redirects the lists with RootDirUrl and leaves both
# updates on.
chk('NET-CERTAUTOUPDATE', 'NET', 'Lists of trusted and blocked certificates are kept up to date', 'High', ['T1553.004', 'T1557'],
    'Windows learns through these lists which certificate authorities are no longer trusted. A PC that does not update them goes on trusting an authority whose keys were stolen.',
    'DisableRootAutoUpdate absent or 0, EnableDisallowedCertAutoUpdate absent or 1', 'Both absent (updated)', 'Low',
    'The PC fetches the lists from Windows Update. In a network without Internet access, put them on a server of your own (RootDirUrl) and leave the update on.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot', 'DisableRootAutoUpdate', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot', 'EnableDisallowedCertAutoUpdate', 1, eff=1)],
    basis='VERIFIED: Configure trusted roots and disallowed certificates (Microsoft Learn): the two values and their meaning; ICM.admx (DisableRootAutoUpdate)', refs=[R_CERTLISTS, R_EMUDHRA])
# Sources of NET-UNCHARDEN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Values for SYSVOL and NETLOGON. RequireMutualAuthentication=1, RequireIntegrity=1 for both.
#   [https://support.microsoft.com/help/3000483]
# - Built in on Windows 10+. required by default for both shares; no registry value by default.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/overview-of-threat-mitigations-in-windows-10]
# - Built-in names. NETLOGON, SYSVOL, RequireMutualAuthentication, RequireIntegrity. [C:\Windows\System32\drivers\mup.sys
#   (string search of the file, 26300.10251)]
chk('NET-UNCHARDEN', 'NET', 'Hardened UNC paths for SYSVOL and NETLOGON', 'Medium', ['T1557'],
    'Requires mutual authentication and integrity when the client fetches Group Policy scripts and settings, so a spoofed server cannot push malicious policy (MS15-011).',
    'RequireMutualAuthentication=1, RequireIntegrity=1 for \\\\*\\SYSVOL and \\\\*\\NETLOGON', 'Applied by default on Windows 10+', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', r'\\*\%s' % share,
                 'RequireMutualAuthentication=1, RequireIntegrity=1', type='String', cmp='eqns',
                 eff='RequireMutualAuthentication=1, RequireIntegrity=1') for share in ('SYSVOL', 'NETLOGON')],
    applies=DOMAIN, basis='INFERENCE: MS15-011 hardened UNC path policy' '. VERIFIED (1.35.0): Values for SYSVOL and NETLOGON: RequireMutualAuthentication=1, RequireIntegrity=1 for both; Built in on Windows 10+: required by default for both shares; no registry value by default',
    refs=['https://support.microsoft.com/help/3000483', 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/overview-of-threat-mitigations-in-windows-10'])
# Sources of NET-KERBAES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 2147483640 = AES128, AES256, future types. 0x7FFFFFF8 is the advised value without RC4 (the article speaks of domain
#   controllers).
#   [https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/how-to-manage-rc4-hardening-%E2%80%93-definitive-guide/4515923]
# - Default RC4 and AES. Windows 10 supports RC4 and AES, DES off.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos]
# - no source found: No restart. not stated on either page.
chk('NET-KERBAES', 'NET', 'Kerberos limited to AES encryption types', 'Medium', ['T1558.003', 'T1558.004'],
    'RC4 Kerberos tickets are fast to crack offline (Kerberoasting) and DES is broken. Microsoft began defaulting DCs to AES-SHA1 tickets in 2026 (CVE-2026-20833 phases).',
    'SupportedEncryptionTypes = 2147483640 (AES128, AES256, future types)', 'RC4 and AES allowed', 'Medium',
    'Services and accounts that still need RC4 fail to authenticate. Check DC Kerberos events before enforcing.', S,
    targets=[reg(HK_POL_SYS + r'\Kerberos\Parameters', 'SupportedEncryptionTypes', 2147483640, eff=None, cmp='fn',
                 absentStatus='Fail', fn='Test-PlKerbAesOnly')],
    applies=DOMAIN, basis='VERIFIED: Microsoft RC4 deprecation phases (January/April 2026)', refs=[R_RC4, R_RC4KB])

# =========================================================== RA
HK_TS = r'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
HK_TSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
# Sources of RA-RDP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - fDenyTSConnections 1 = off, default off, policy wins. As stated.
#   [C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-t..instationextensions_10.0.26100.1 (decoded) ;
#   https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices]
# - no source found: Open sessions are not dropped. No source found.
chk('RA-RDP', 'RA', 'Remote Desktop disabled', 'High', ['T1021.001', 'T1133'],
    'RDP is a top ransomware initial-access and lateral-movement channel, both brute-forced from the internet and abused with stolen credentials.',
    'fDenyTSConnections = 1, in the policy where one is set', 'Disabled (1)', 'High', 'Remote Desktop into this machine stops working. RDP sessions in progress are not dropped.', S,
    targets=[reg(HK_TS, 'fDenyTSConnections', 1, def_=1, eff=1, off=0, policy=(HK_TSPOL, 'fDenyTSConnections')),
             reg(HK_TSPOL, 'fDenyTSConnections', 1, eff=1, off=0, local=(HK_TS, 'fDenyTSConnections'))], toggle='Remote Desktop off',
    basis='VERIFIED: fDenyTSConnections (0 turns Remote Desktop on, 1 off; RDP troubleshooting page), and that Remote Desktop uses the setting of the PC only while the policy "Allow users to connect remotely by using Remote Desktop Services" is not configured (Policy CSP RemoteDesktopServices; the value name of the policy is in TerminalServer.admx)',
    refs=[R_RDPTROUBLE, R_RDSCSP])
# Sources of RA-RDPNLA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default 1; policy wins. UserAuthentication = 1 in the listener; not configured: enforced since Windows 8.
#   [C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-t..instationextensions_10.0.26100.1 (decoded) ;
#   C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml]
# - NLA stops unauthenticated reach of BlueKeep-like bugs. Partial mitigation: sign-in is needed before the flaw can be
#   triggered.
#   [https://www.microsoft.com/en-us/msrc/blog/2019/05/prevent-a-worm-by-updating-remote-desktop-services-cve-2019-0708]
# - Clients without CredSSP cannot connect. NLA needs a client that supports it.
#   [C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml]
chk('RA-RDPNLA', 'RA', 'Remote Desktop requires Network Level Authentication', 'High', ['T1021.001', 'T1110'],
    'Without NLA, unauthenticated users reach the full logon screen, which allows pre-auth exploits (BlueKeep class) and username harvesting.',
    'UserAuthentication = 1, in the policy where one is set', 'Required (1)', 'Low', 'Very old RDP clients cannot connect.', E,
    targets=[reg(HK_TS + r'\WinStations\RDP-Tcp', 'UserAuthentication', 1, def_=1, eff=1, policy=(HK_TSPOL, 'UserAuthentication')),
             reg(HK_TSPOL, 'UserAuthentication', 1, eff=1, local=(HK_TS + r'\WinStations\RDP-Tcp', 'UserAuthentication'))],
    basis='VERIFIED: Policy CSP ADMX_TerminalServer (UserAuthentication under the Terminal Services policy key; the local setting is enforced only while the policy is not configured); INFERENCE: RDP-Tcp UserAuthentication, the local setting',
    refs=[R_TSCSP])
# Sources of RA-RDPTLS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - SecurityLayer 0/1/2, MinEncryptionLevel 1-4. As stated.
#   [https://learn.microsoft.com/en-us/windows/win32/termserv/win32-tsgeneralsetting]
# - was wrong in 1.34.0: defText "Negotiate". The listener ships with SecurityLayer = 2 (TLS) and MinEncryptionLevel = 2
#   (Client Compatible). Windows 10 22H2 was not checked; the answer file page still gives 1
#   (https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-rdp-winstationextensions-securitylayer).
#   [C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-t..instationextensions_10.0.26100.1 (decoded) ; RDP-Tcp on the test
#   PC]
# - was wrong in 1.34.0: MinEncryptionLevel >= 3 forces 128-bit encryption beside TLS. The level applies to native RDP
#   encryption only, not to TLS, so with SecurityLayer 2 it changes nothing.
#   [C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml (TS_ENCRYPTION_EXPLAIN) ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices]
# RA-RDPTLS, finding of 1.35.0 (R-466): the listener of Windows 11 24H2 and later comes with SecurityLayer 2 (TLS) and
# MinEncryptionLevel 2, not with "Negotiate" (component manifest of 26100.1, and RDP-Tcp of the 26H2 test PC). The answer
# file page still names 1, so 1 stays the default for older releases, where nothing newer was found. The encryption level
# counts for the old security layer of RDP only (TerminalServer.adml): beside TLS it is a second line.
chk('RA-RDPTLS', 'RA', 'Remote Desktop uses TLS and high encryption', 'Low', ['T1557', 'T1021.001'],
    'Forcing the TLS security layer and High encryption prevents downgrade to native RDP encryption.',
    'SecurityLayer = 2, MinEncryptionLevel = 3 or higher, by policy or in the settings of the listener', 'TLS with level Client Compatible from Windows 11 24H2 on; negotiated before', 'Low', 'Clients without TLS cannot connect. The encryption level counts only for the old security layer of RDP, in case that is ever switched back on.', E,
    targets=[reg(HK_TSPOL, 'SecurityLayer', 2, eff=1, effRules=[{'minBuild': 26100, 'eff': 2}], unset=(HK_TS + r'\WinStations\RDP-Tcp', 'SecurityLayer', True)),
             reg(HK_TSPOL, 'MinEncryptionLevel', 3, eff=2, cmp='ge', unset=(HK_TS + r'\WinStations\RDP-Tcp', 'MinEncryptionLevel', True))],
    applies={'notFamilies': ['Home'], 'why': 'Home editions cannot accept Remote Desktop connections.'},
    basis='INFERENCE: CIS Remote Desktop Services security settings; the values of the same names under WinStations\\RDP-Tcp, which count while the policy is not configured; 4 (FIPS) is stricter than 3; VERIFIED: Remote Desktop host needs Pro, Enterprise or Education' '. VERIFIED (1.35.0): SecurityLayer 0/1/2, MinEncryptionLevel 1-4: As stated',
    refs=['https://learn.microsoft.com/en-us/windows/win32/termserv/win32-tsgeneralsetting'])
# Sources of RA-RDPPORT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - PortNumber 3389. As stated. [C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-t..instationextensions_10.0.26100.1
#   (decoded) ; https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/change-listening-port]
chk('RA-RDPPORT', 'RA', 'Remote Desktop listening port (review)', 'Info', ['T1021.001', 'T1571'],
    'A changed RDP port is obscurity, not security. On a machine you didn\'t configure, it can also mean someone set up hidden remote access.',
    'Port documented', '3389', 'None', 'Informational.', N,
    targets=[reg(HK_TS + r'\WinStations\RDP-Tcp', 'PortNumber', 3389, def_=3389, eff=3389, readonly=True)], info=True,
    basis='INFERENCE: RDP-Tcp PortNumber' '. VERIFIED (1.35.0): PortNumber 3389: As stated',
    refs=['https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/change-listening-port'])
# Sources of RA-ASSIST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - fAllowToGetHelp local and policy, fAllowUnsolicited; policy wins. As stated.
#   [C:\Windows\PolicyDefinitions\en-US\RemoteAssistance.adml ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteassistance]
# - Solicited help allowed by default. fAllowToGetHelp on; the Learn answer file page says false. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-remoteassistance-exe_10.0.26100.*]
# - Baseline. Solicited Remote Assistance Disabled.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
chk('RA-ASSIST', 'RA', 'Remote Assistance disabled', 'Medium', ['T1219', 'T1021'],
    'Remote Assistance and unsolicited offers give another party interactive control of the session. It is abused in tech-support scams.',
    'fAllowToGetHelp = 0, in the policy where one is set; fAllowUnsolicited = 0', 'Solicited Remote Assistance allowed', 'Low', 'Remote Assistance invitations stop working (Quick Assist is separate).', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance', 'fAllowToGetHelp', 0, eff=1, policy=(HK_TSPOL, 'fAllowToGetHelp')),
             reg(HK_TSPOL, 'fAllowToGetHelp', 0, eff=1, local=(r'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance', 'fAllowToGetHelp')),
             reg(HK_TSPOL, 'fAllowUnsolicited', 0, eff=0)],
    toggle='Remote Assistance off',
    basis='VERIFIED: Policy CSP RemoteAssistance (fAllowToGetHelp and fAllowUnsolicited under the Terminal Services policy key; users decide in System Properties only while the solicited policy is not configured); INFERENCE: fAllowToGetHelp under Control\\Remote Assistance, the local setting',
    refs=[R_RACSP])
# Sources of RA-WINRM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Manual and stopped on clients. Demand start; clients have to start it by hand; no listener by default. [Decoded WinRM
#   manifest (26100) and service on the test PC ;
#   https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management]
# - no source found: List of tools that stop (Server Manager, Admin Center, Intune, Configuration Manager). Not looked up tool
#   by tool.
chk('RA-WINRM', 'RA', 'WinRM (PowerShell remoting) service not running', 'Medium', ['T1021.006'],
    'WinRM gives remote command execution to anyone with valid admin credentials, so it is a standard lateral-movement path.',
    'WinRM disabled and stopped', 'Manual (stopped) on client SKUs', 'High',
    'Breaks PowerShell remoting, Intune/SCCM features and remote management tools that use WS-Man.', S,
    targets=[svc('WinRM', 'Disabled', 'Stopped', okStart=['Disabled', 'Manual'], okStatus=['Stopped'], defStart='Manual')],
    toggle='WinRM off', basis='INFERENCE: WinRM service' '. VERIFIED (1.35.0): Manual and stopped on clients: Demand start; clients have to start it by hand; no listener by default',
    refs=['https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management'])
# What winrm set and Set-Item WSMan: write, read while the policy of the same setting is not configured (1.34.0).
HK_WSMAN = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
# Sources of RA-WINRMAUTH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Client Basic on, service Basic off, unencrypted off on both by default. As stated; the ADML text says the opposite for the
#   client.
#   [https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management]
# - only partly so in 1.34.0: "Scripts that use Basic over HTTP stop working". With AllowBasic = 0 the client uses no Basic at
#   all, so Basic over HTTPS stops too. [C:\Windows\PolicyDefinitions\en-US\WindowsRemoteManagement.adml]
# - DisableRunAs. Stored RunAs passwords are erased and must be entered again after it is turned off.
#   [C:\Windows\PolicyDefinitions\en-US\WindowsRemoteManagement.adml ;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement]
# - Baseline. All five values the same.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
# RA-WINRMAUTH, 1.35.0 (R-528): AllowBasic = 0 stops Basic altogether, over HTTPS too (WindowsRemoteManagement.adml),
# and the values are those of the Microsoft security baseline.
chk('RA-WINRMAUTH', 'RA', 'WinRM disallows Basic auth and unencrypted traffic', 'Medium', ['T1021.006', 'T1557'],
    'Basic authentication sends reusable credentials and unencrypted WinRM exposes command content on the wire.',
    'Client and Service AllowBasic = 0, AllowUnencryptedTraffic = 0; Service DisableRunAs = 1', 'Client Basic allowed', 'Low',
    'Scripts that use -Authentication Basic stop working, over HTTPS as well.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowBasic', 0, eff=1, unset=(HK_WSMAN + r'\Client', 'auth_basic')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowUnencryptedTraffic', 0, eff=0, unset=(HK_WSMAN + r'\Client', 'allow_unencrypted')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowBasic', 0, eff=0, unset=(HK_WSMAN + r'\Service', 'auth_basic')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowUnencryptedTraffic', 0, eff=0, unset=(HK_WSMAN + r'\Service', 'allow_unencrypted')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'DisableRunAs', 1, eff=0)],
    basis='VERIFIED: WindowsRemoteManagement.admx and .adml, and the Microsoft security baseline (the values); INFERENCE: auth_basic and allow_unencrypted under CurrentVersion\\WSMAN, where winrm set keeps the setting of the PC (both names are in WsmSvc.dll)' '. VERIFIED (1.35.0): Client Basic on, service Basic off, unencrypted off on both by default: As stated; the ADML text says the opposite for the client; Stored RunAs passwords are erased and must be entered again after it is turned off',
    refs=['https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management', 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement'])
# RA-WINRMCRED (1.35.0, R-549): RA-WINRMAUTH left out three ways of WinRM to lose a password. Source: WindowsRemoteManagement.admx
# and .adml (CredSSP not configured: not used; CbtHardeningLevel None, Relaxed is the default, Strict). The settings of the
# PC stand under CurrentVersion\WSMAN as auth_credssp, trusted_hosts and cbt_hardening_level: read out of WsmSvc.dll of Windows
# 11 26H2, where they stand beside auth_basic and allow_unencrypted; not tried out, so INFERENCE. Decision: the list of trusted
# hosts and the hardening level are reported only. Emptying a list would cut connections somebody set up, and the level takes
# two policy values at once.
chk('RA-WINRMCRED', 'RA', 'WinRM hands no password to other computers', 'Medium', ['T1021.006', 'T1557'],
    'With CredSSP the other computer receives the password itself. With "*" as trusted hosts, sign-ins go to computers that proved nothing about who they are. Without channel binding, a sign-in can be passed on to this PC by somebody in between.',
    'Client and Service AllowCredSSP = 0, no "*" among the trusted hosts, CbtHardeningLevel Relaxed or Strict', 'CredSSP off, no trusted hosts, Relaxed', 'Low',
    'Scripts that sign in with -Authentication CredSSP, to go on from there to a third computer, stop working. Trusted hosts and the channel binding level are reported only: set them with Set-Item WSMan:\\localhost\\Client\\TrustedHosts and winrm set winrm/config/service/auth.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowCredSSP', 0, eff=0, unset=(HK_WSMAN + r'\Client', 'auth_credssp')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowCredSSP', 0, eff=0, unset=(HK_WSMAN + r'\Service', 'auth_credssp')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'TrustedHostsList', '', type='String', eff='', cmp='fn', fn='Test-PlTrustedHostsNamed', readonly=True, unset=(HK_WSMAN + r'\Client', 'trusted_hosts')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'CbtHardeningLevel', 'Relaxed', type='String', eff='Relaxed', cmp='fn', fn='Test-PlChannelBindingOn', readonly=True, unset=(HK_WSMAN + r'\Service', 'cbt_hardening_level'))],
    basis='VERIFIED: WindowsRemoteManagement.admx and .adml (AllowCredSSP, TrustedHostsList, CbtHardeningLevel and their defaults); INFERENCE: auth_credssp, trusted_hosts and cbt_hardening_level under CurrentVersion\\WSMAN (names in WsmSvc.dll)')
# RA-RDPSERVERAUTH (1.35.0, R-551). Source: TerminalServer.admx, TS_SERVER_AUTH (0 connect all the same, 1 do not connect, 2 warn;
# not configured: Remote Desktop Connection or the .rdp file decides, and that program warns by default). Decision: 2 is
# written, as 1 refuses every PC with the certificate Windows makes for itself.
chk('RA-RDPSERVERAUTH', 'RA', 'Remote Desktop does not connect silently to an unproven computer', 'Medium', ['T1557', 'T1021.001'],
    'With this policy at 0, a computer that stands in for the real one receives the session and the password, and nobody sees a warning.',
    'AuthenticationLevel absent, 1 or 2', 'Not configured (Remote Desktop Connection warns)', 'Low', 'People see a warning for computers with a self-made certificate and can still connect.', E,
    targets=[reg(HK_TSPOL, 'AuthenticationLevel', 2, eff=2, cmp='in', ok=[1, 2])],
    basis='VERIFIED: TerminalServer.admx and .adml (TS_SERVER_AUTH: the three values, and what decides without the policy)')
# Sources of RA-SSHD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Not installed on clients. Not installed on Windows 10 1809 and later (the table does not name Windows 11); OpenSSH.Server
#   is Not Present here. [https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview ; DISM on
#   the test PC]
# - no source found: VS Code, Ansible, SCP and SFTP stop. Not looked up tool by tool.
chk('RA-SSHD', 'RA', 'OpenSSH server not running', 'Medium', ['T1021.004'],
    'An SSH server gives remote shell access and port forwarding. It is non-default on Windows clients.',
    'sshd absent or disabled', 'Not installed', 'High', 'Breaks SSH access to this machine.', S,
    targets=[svc('sshd', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')], toggle='SSH server off',
    basis='INFERENCE: OpenSSH Server service name sshd' '. VERIFIED (1.35.0): Not installed on clients: Not installed on Windows 10 1809 and later (the table does not name Windows 11); OpenSSH.Server is Not Present here',
    refs=['https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview'])
# Sources of RA-REMREG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Disabled on clients. start=disabled. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-remoteregistry-service_10.0.26100.* and service on the test PC]
chk('RA-REMREG', 'RA', 'Remote Registry service disabled', 'Medium', ['T1012', 'T1112'],
    'Remote Registry allows remote reading and writing of registry hives (credential harvesting, remote persistence) for authenticated admins.',
    'RemoteRegistry Disabled', 'Disabled on Windows 10/11 clients', 'Medium', 'Breaks some inventory and vulnerability scanners that read the registry remotely.', E,
    targets=[svc('RemoteRegistry', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Disabled')], toggle='Remote Registry off',
    basis='INFERENCE: RemoteRegistry default start type on client SKUs')
# Sources of RA-QUICKASSIST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Storm-1811, block or uninstall if not used. As stated.
#   [https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/]
# - App name and removal. Same package name.
#   [https://learn.microsoft.com/en-us/windows/client-management/client-tools/quick-assist]
# - only partly so in 1.34.0: "on Windows 10 also the capability". Preinstalled until Windows 11 Insider build 22572, so
#   Windows 11 21H2 (22000) has the capability too.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/features-on-demand-non-language-fod]
# RA-QUICKASSIST, 1.35.0 (R-528): the capability is part of Windows until Insider build 22572, so Windows 11 21H2 has
# it as well as Windows 10 (Features on Demand, Microsoft Learn). The target covers it already.
chk('RA-QUICKASSIST', 'RA', 'Quick Assist removed (if not used)', 'Medium', ['T1219.002', 'T1566.004'],
    'Storm-1811 (Black Basta) vishing campaigns talked users into opening Quick Assist sessions. Microsoft recommends blocking or uninstalling remote assistance tools that are not in use.',
    'Quick Assist app not installed (Store app and the Windows 10 capability)', 'Installed (Store app; on Windows 10 and Windows 11 21H2 also the App.Support.QuickAssist capability)', 'Medium',
    'Not reversible from Palisade; reinstall from the Microsoft Store if needed. Removes the app for all users and the provisioned copy. On Windows 10 and Windows 11 21H2 it also removes the Quick Assist capability, which Optional features can add back.', S,
    targets=[appx('MicrosoftCorporationII.QuickAssist'), feat('App.Support.QuickAssist~~~~')], toggle='Quick Assist removed', admin=True,
    basis='VERIFIED: Microsoft Threat Intelligence, Storm-1811 Quick Assist abuse (May 2024); INFERENCE: capability App.Support.QuickAssist~~~~0.0.1.0, installed on Windows 10 22H2 (seen on the test PC)', refs=[R_QA])
# Sources of RA-RMM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - RMM tools abused by attackers. Names ScreenConnect and NetSupport Manager.
#   [https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/]
# - no source found: AnyDesk, TeamViewer, Atera, ngrok, cloudflared. Not looked up.
chk('RA-RMM', 'RA', 'Remote access / RMM / tunneling tools present (review)', 'Medium', ['T1219', 'T1572'],
    'Legitimate RMM tools (AnyDesk, ScreenConnect, TeamViewer, Atera, NetSupport...) and tunnels (ngrok, cloudflared) are favorite persistence and C2 channels because they are signed and allow-listed.',
    'Only sanctioned remote access tools', 'None', 'None', 'Read-only. Matches are listed on the Running & Persistence tab.', N,
    eval_='Test-PlInventoryFinding', stage='Post', basis='INFERENCE: name/publisher/path signatures in the rules data block' '. VERIFIED (1.35.0): RMM tools abused by attackers: Names ScreenConnect and NetSupport Manager', refs=['https://attack.mitre.org/techniques/T1219/', 'https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/'])

# =========================================================== CRED
LSAPPL_POL = (r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'RunAsPPL')
LSAPPL_REC = [{'maxBuild': 22620, 'rec': 1, 'ok': [1],
               'why': 'On this release only 1 turns LSA protection on: 2 (without the UEFI lock) is enforced from Windows 11 22H2 on.'}]
# Sources of CRED-LSAPPL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - RunAsPPL 1 = UEFI lock, 2 = no lock, 2 enforced from 22H2 on; events 3033, 3063, Wininit 12. stated there.
#   [https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection]
# - only partly so in 1.34.0: default: only new installs that are joined and can run memory integrity. an upgrade to 24H2 runs
#   an audit and turns LSA protection on by itself when nothing incompatible is found.
#   [https://learn.microsoft.com/en-us/windows/whats-new/whats-new-windows-11-version-24h2]
# - was wrong in 1.34.0: off on a PC that is not joined. workgroup PC without running VBS: RunAsPPL 2 and RunAsPPLBoot 2,
#   LSASS protected at level 4, no journal entry of Palisade. [registry and Wininit event 12 of the test PC;
#   C:\ProgramData\Palisade\changes.jsonl]
# CRED-LSAPPL, 1.35.0 (R-528): an upgrade to Windows 11 24H2 turns it on by itself after an audit that finds nothing
# incompatible, on PCs in no domain too (What is new in Windows 11 24H2, Microsoft Learn). The test PC, in a
# workgroup, shows it: RunAsPPL 2 and no entry of Palisade in the journal. R-190 in docs/REVIEW.md had this wrong.
chk('CRED-LSAPPL', 'CRED', 'LSA protection (LSASS as a protected process)', 'High', ['T1003.001'],
    'Running LSASS as PPL blocks non-protected processes (Mimikatz, procdump, most credential dumpers) from opening LSASS memory and loading unsigned plug-ins.',
    'RunAsPPL = 1 (UEFI lock) or 2 (no lock, Windows 11 22H2 and later); 1 on Windows 10', 'On for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity; Windows 11 24H2 and later also turn it on by themselves after an audit period; otherwise off', 'Medium',
    'Third-party LSA plug-ins/drivers that do not meet Microsoft signing requirements fail to load (some smart-card and SSO agents). Restart required. Turning it off (RunAsPPL = 0) has no effect while the UEFI lock (value 1) is in place; that needs Microsoft\'s LSA protected process opt-out tool.', E,
    # The policy value (1.35.0, R-543): LocalSecurityAuthority.admx (ConfigureLsaProtectedProcess, Windows 10 1903 and later) and
    # Policy CSP LocalSecurityAuthority: it stands under Policies\Microsoft\Windows\System and wins over Control\Lsa. Before, a PC
    # that Intune or Group Policy protects got a warning, and one where the policy says 0 passed on its local value.
    targets=[reg(HK_LSA, 'RunAsPPL', 2, eff=None, cmp='in', ok=[1, 2], absentStatus='Warn', noDefault=True, off=0, policy=LSAPPL_POL, recRules=LSAPPL_REC),
             reg(LSAPPL_POL[0], LSAPPL_POL[1], 2, eff=None, cmp='in', ok=[1, 2], absentStatus='Warn', noDefault=True, off=0, local=(HK_LSA, 'RunAsPPL'), recRules=LSAPPL_REC)],
    toggle='LSA protection on', reboot=True, runtimeFn='Get-PlLsaPplRuntime', runtimeDefault=True,
    basis='VERIFIED: Configure added LSA protection (RunAsPPL 1 with UEFI lock, 2 without, which is enforced only on Windows 11 22H2 and later; on by default for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity); Policy CSP LocalSecurityAuthority (the policy writes to Policies\\Microsoft\\Windows\\System, which is read first); the event 12 of Wininit that says LSASS started as a protected process', refs=[R_LSA, R_LSACSP])
# Sources of CRED-WDIGEST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 keeps clear text; absent = off since 8.1. stated there, same key. [https://support.microsoft.com/help/2871997]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1003/001/ ; https://attack.mitre.org/techniques/T1112/]
chk('CRED-WDIGEST', 'CRED', 'WDigest cleartext credential caching disabled', 'Critical', ['T1003.001', 'T1112'],
    'UseLogonCredential = 1 makes LSASS keep cleartext passwords for WDigest. Attackers set it, then wait for the next logon to harvest cleartext.',
    'UseLogonCredential absent or 0', 'Absent (off since Windows 8.1)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0, eff=0)],
    toggle='WDigest cleartext caching off', basis='INFERENCE: WDigest UseLogonCredential (KB2871997 behavior)' '. VERIFIED (1.35.0): 1 keeps clear text; absent = off since 8.1: stated there, same key',
    refs=['https://support.microsoft.com/help/2871997'])
# Sources of CRED-LMHASH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - default on, applies at the next password change, no restart. enabled on clients; NoLMHash=4,1.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change
#   ; C:\Windows\INF\defltbase.inf line 95]
# - only partly so in 1.34.0: still matters on current builds. says the policy is gone and does not apply to new versions;
#   samsrv.dll and defltbase.inf of 26H2 still hold NoLMHash.
#   [https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1003/002/]
chk('CRED-LMHASH', 'CRED', 'LM hashes are not stored', 'High', ['T1003.002'],
    'LM hashes are trivially crackable.',
    'NoLMHash = 1', 'On (1)', 'Low', 'Takes effect at the next password change.', E,
    targets=[reg(HK_LSA, 'NoLMHash', 1, eff=1)], basis='INFERENCE: CIS "Do not store LAN Manager hash value"' '. VERIFIED (1.35.0): default on, applies at the next password change, no restart: enabled on clients; NoLMHash=4,1',
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change'])
# Sources of CRED-BLANKPW, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - default on, console only. enabled on clients; network and Remote Desktop refused.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1078/003/]
chk('CRED-BLANKPW', 'CRED', 'Accounts with blank passwords limited to console logon', 'High', ['T1078.003'],
    'Without this, a local account with an empty password can be used over the network.',
    'LimitBlankPasswordUse = 1', 'On (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'LimitBlankPasswordUse', 1, eff=1)], basis='INFERENCE: CIS "Accounts: Limit local account use of blank passwords"' '. VERIFIED (1.35.0): default on, console only: enabled on clients; network and Remote Desktop refused',
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only'])
# Sources of CRED-CACHED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - default 10, REG_SZ, 0 to 50, no restart. same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available
#   ; C:\Windows\INF\sceregvl.inf]
# - no source found: CIS 4, ACSC 1. cyber.gov.au did not answer, CIS text is not public.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1003/005/]
chk('CRED-CACHED', 'CRED', 'Cached domain logons limited', 'Medium', ['T1003.005'],
    'Each cached domain logon is an offline-crackable verifier (DCC2). Fewer cached entries mean fewer harvestable credentials on stolen or compromised laptops.',
    'CachedLogonsCount <= 4 (ACSC: 1)', '10', 'Medium', 'Users beyond the cache limit cannot log on while off-network.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'CachedLogonsCount', '4', type='String', eff=10, cmp='le')],
    applies=DOMAIN, basis='INFERENCE: CIS (<=4); ACSC recommends 1' '. VERIFIED (1.35.0): default 10, REG_SZ, 0 to 50, no restart: same', refs=[R_ACSC, 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available'])
# Sources of CRED-CREDSSP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowEncryptionOracle 0 / 1 / 2, default Mitigated. 0 force updated clients, 1 mitigated, 2 vulnerable; mitigated is the
#   default since 8 May 2018. [C:\Windows\PolicyDefinitions\CredSsp.admx and en-US\CredSsp.adml;
#   https://support.microsoft.com/help/4093492]
# - was wrong in 1.34.0: no restart needed (reboot not set). a change of the setting needs a restart.
#   [https://support.microsoft.com/help/4093492]
# - was wrong in 1.34.0: effect: Remote Desktop to unpatched hosts fails. a client at Mitigated already refuses unpatched
#   servers; what 0 adds is that services on the test PC refuse unpatched clients. [https://support.microsoft.com/help/4093492
#   (interoperability table)]
# - ATT&CK T1557. adversary in the middle, which is how CVE-2018-0886 is used. [https://attack.mitre.org/techniques/T1557/]
# CRED-CREDSSP, finding of 1.35.0 (R-462): KB4093492 asks for a restart after a change, which the check did not say, and its
# table shows another effect than the one named here: a client at the default (Mitigated) already refuses servers without
# the update of 2018. What 0 adds is the other direction.
chk('CRED-CREDSSP', 'CRED', 'CredSSP encryption oracle remediation: force updated clients', 'Medium', ['T1557'],
    'Blocks CredSSP sessions with unpatched peers (CVE-2018-0886), which could otherwise be abused to execute code on the target.',
    'AllowEncryptionOracle = 0', 'Mitigated (1)', 'Low', 'Clients without the CredSSP update of 2018 can no longer connect to this PC over Remote Desktop or WinRM with CredSSP. Restart required.', E,
    targets=[reg(HK_POL_SYS + r'\CredSSP\Parameters', 'AllowEncryptionOracle', 0, eff=1)], reboot=True,
    basis='VERIFIED: KB4093492 (0 Force updated clients, 1 Mitigated, the default since May 2018; the interoperability table; a restart is needed)', refs=[R_CREDSSPKB])
# Sources of CRED-AUTOLOGON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: any admin-level tool can read the password. BUILTIN\Users has read access to the key; Learn says
#   authenticated users can read it remotely.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon and the ACL
#   of the Winlogon key on the test PC]
# - AutoAdminLogon and DefaultPassword are REG_SZ; "1" turns it on. same names and types.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon]
# - ATT&CK T1552.002. credentials in the registry, autologon named. [https://attack.mitre.org/techniques/T1552/002/]
# CRED-AUTOLOGON, 1.35.0 (R-528): the risk said that a tool of an administrator can read the password. Every user can:
# BUILTIN\Users has read access to the key (its rights on Windows 11 26H2), and Microsoft warns that authenticated
# users can read it over the network (Turn on automatic logon, Microsoft Learn).
chk('CRED-AUTOLOGON', 'CRED', 'No automatic logon with a stored cleartext password', 'Critical', ['T1552.002'],
    'AutoAdminLogon with a DefaultPassword value stores the account password in cleartext in HKLM, where every user and every program on the PC can read it, and signed-in users of other PCs remotely when the Remote Registry service runs. AutoAdminLogon without DefaultPassword (Sysinternals Autologon keeps it as an LSA secret) shows no clear text, and the PC still signs in by itself.',
    'DefaultPassword absent; AutoAdminLogon = 0', 'Absent', 'Medium',
    'The machine will stop logging on automatically. The stored password is never written to the change journal and cannot be restored.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'DefaultPassword', None, type='String', cmp='absent', sensitive=True),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'AutoAdminLogon', '0', type='String', eff='0', cmp='in', ok=['0'])],
    basis='VERIFIED: Turn on automatic logon in Windows (AutoAdminLogon, DefaultPassword in clear text, readable by authenticated users)', refs=['https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon'])
# Sources of CRED-LAPS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - policy roots, BackupDirectory, join state. first root with a value counts; 0 or absent is off.
#   [https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings ;
#   https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1550/002/ ; https://attack.mitre.org/techniques/T1078/003/]
chk('CRED-LAPS', 'CRED', 'Windows LAPS manages a local administrator password', 'Medium', ['T1550.002', 'T1078.003'],
    'Without LAPS, local admin passwords are often identical across a fleet, so one dumped hash gives pass-the-hash access everywhere.',
    'The policy in force backs the password up to Microsoft Entra ID or Active Directory, as this device is joined (or legacy LAPS manages it)', 'Not configured', 'None', 'Read-only. Configure through Intune or Group Policy.', N,
    eval_='Test-PlLaps', applies=JOINED, basis='VERIFIED: Windows LAPS policy settings (the four policy roots, the first that holds a value in force; BackupDirectory 0 or absent is Disabled) and the Windows LAPS overview (backup by join state)', refs=[R_LAPS, R_LAPS_POLICY])
# Sources of CRED-URA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: expected holders are the Windows defaults. Windows' own default template gives SeImpersonatePrivilege
#   also to S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229 (RESTRICTED SERVICES\PrintSpoolerService).
#   [C:\Windows\INF\defltbase.inf line 185; LsaEnumerateAccountsWithUserRight on the test PC]
# - was wrong in 1.34.0: that holder is accepted. PRIV_EXPECTED lacks the SID and PRIV_SERVICE_SID_PREFIXES has no S-1-5-99-,
#   so the code reports "unexpected holder". [tools\rules_src.py lines 962-978; src\40_eval.ps1
#   line 1866]
# - the other 13 rights. same holders as PRIV_EXPECTED. [C:\Windows\INF\defltbase.inf lines 174-217]
# - only partly so in 1.34.0: default: Administrators and built-in service SIDs. Backup Operators hold SeBackupPrivilege and
#   SeRestorePrivilege by default. [C:\Windows\INF\defltbase.inf]
chk('CRED-URA', 'CRED', 'Sensitive privileges held only by expected principals', 'High', ['T1134', 'T1068', 'T1003'],
    'Extra holders of SeDebug, SeImpersonate, SeLoadDriver, SeBackup/Restore, SeTakeOwnership, SeTcb or SeCreateToken can escalate to SYSTEM or read any file. Unexpected grants are a persistence trick.',
    'Only Windows default holders', 'Administrators and built-in service SIDs', 'None', 'Read-only. Review with secpol.msc > User Rights Assignment.', N,
    eval_='Test-PlUserRights', admin=True, basis='INFERENCE: secedit export [Privilege Rights]; expected holders are Windows defaults')
# Sources of CRED-DENYNET, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: checks that network and Remote Desktop logon are denied. reads SeDenyNetworkLogonRight only.
#   [src\40_eval.ps1 line 1996]
# - S-1-5-113 stops use of local accounts. both rights are named; S-1-5-114 is for servers in a cluster.
#   [https://support.microsoft.com/kb/4488256]
# - only partly so in 1.34.0: not configured by default. the network right holds Guest, the Remote Desktop one nobody.
#   [C:\Windows\INF\defltbase.inf lines 212-213]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1550/002/ ; https://attack.mitre.org/techniques/T1021/002/]
# CRED-DENYNET, finding of 1.35.0 (R-471): the text promised network and Remote Desktop logon, the code read the network
# right alone. Microsoft's baseline sets both (MSB-10311, MSB-10312), so both are asked for. S-1-5-114 (local account and
# member of Administrators) is accepted as well: it stops the case this is about, a shared local administrator password.
chk('CRED-DENYNET', 'CRED', 'Local accounts denied network and Remote Desktop logon (domain-joined)', 'High', ['T1550.002', 'T1021.002', 'T1021.001'],
    'Denying network logon to the "Local account" SID (S-1-5-113) stops local-admin pass-the-hash lateral movement across a domain.',
    'SeDenyNetworkLogonRight and SeDenyRemoteInteractiveLogonRight include S-1-5-113 or S-1-5-114', 'Guest only for the network, no one for Remote Desktop', 'High', 'Read-only. Breaks remote management with local accounts; configure through Group Policy.', N,
    eval_='Test-PlDenyNetworkLocal', admin=True, applies=DOMAIN, basis='INFERENCE: CIS/MS baseline for member workstations' '. VERIFIED (1.35.0): S-1-5-113 stops use of local accounts: both rights are named; S-1-5-114 is for servers in a cluster',
    refs=['https://support.microsoft.com/kb/4488256'])

# =========================================================== ACCT
# Sources of ACCT-ADMIN500, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Disabled by default. Setup disables it and creates another administrator.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts]
# - only partly so in 1.34.0: Disabled = cannot be used. Safe mode enables it when no other local administrator is enabled.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts]
# ACCT-ADMIN500, 1.35.0 (R-528): Safe Mode turns the account on when no other local administrator is enabled (Local
# accounts, Microsoft Learn), so a strong password matters all the same.
chk('ACCT-ADMIN500', 'ACCT', 'Built-in Administrator account disabled', 'High', ['T1078.003', 'T1110'],
    'The RID-500 account is a well-known target, exempt from Admin Approval Mode by default, and historically exempt from lockout.',
    'Disabled', 'Disabled', 'Medium', 'Make sure another administrator account exists before disabling.', E,
    targets=[lu(500, False)], basis='INFERENCE: well-known RID 500' '. VERIFIED (1.35.0): Disabled by default: Setup disables it and creates another administrator',
    refs=['https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'])
# Sources of ACCT-GUEST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Disabled by default. Same, with a blank password.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts]
# - only partly so in 1.34.0: Nothing visible, no expected breakage. With the sharing model "Guest only", network logons such
#   as SMB fail when Guest is disabled.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# ACCT-GUEST, 1.35.0 (R-528): "no expected breakage" leaves out the sharing model "Guest only": there network sign-ins
# run as Guest and fail without it (Policy CSP LocalPoliciesSecurityOptions). NET-FORCEGUEST sets the other model.
chk('ACCT-GUEST', 'ACCT', 'Guest account disabled', 'High', ['T1078.001'],
    'An enabled Guest account allows unauthenticated-equivalent access.',
    'Disabled', 'Disabled', 'Low', 'Only a PC whose sharing model is "Guest only" (NET-FORCEGUEST) needs the account: its shares stop working.', E, targets=[lu(501, False)], toggle='Guest account off',
    basis='INFERENCE: well-known RID 501' '. VERIFIED (1.35.0): Disabled by default: Same, with a blank password',
    refs=['https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'])
# Sources of ACCT-PWREQ, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - /passwordreq default is yes. Same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)]
# - no source found: The flag overrides the password policy. Documented for Active Directory only.
chk('ACCT-PWREQ', 'ACCT', 'Enabled local accounts require a password', 'High', ['T1078.003'],
    'An account flagged "password not required" may be given an empty password whatever the password policy says, and an account with an empty password can be signed in to by anyone at the PC.',
    'Password required on every enabled local account', 'Required, as net user creates accounts; some accounts are made without it',
    'Low', 'Sets the flag only: each account keeps the password it has, an empty one included, until it is changed. Give an account without a password one first. Together with a minimum password length (ACCT-MINLEN), an empty password can then no longer be set.', E,
    targetsFn='Get-PlPwReqTargets', dynAllow=[{'kind': 'LocalUser', 'prop': 'PasswordRequired'}],
    basis='VERIFIED: net user reference (/passwordreq: whether an account must have a password; the default is yes); INFERENCE: Win32_UserAccount PasswordRequired is that flag; clearing it does not change the current password, as Microsoft describes for the flag in Active Directory, where it overrides the password policy when a password is set', refs=[R_NETUSER])
# Sources of ACCT-ADMINS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Administrator and the first user. Setup creates another account that is a member of Administrators; the built-in one
#   cannot be removed. [https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts]
chk('ACCT-ADMINS', 'ACCT', 'Local Administrators group membership (review)', 'Medium', ['T1098', 'T1136.001'],
    'Every extra member of Administrators is another credential that yields full control. Unknown or orphaned SIDs are a persistence red flag.',
    'Built-in Administrator plus named admins only', 'Administrator and the first user', 'None', 'Read-only.', N,
    eval_='Test-PlAdminGroup', basis='INFERENCE: ADSI WinNT group enumeration of S-1-5-32-544' '. VERIFIED (1.35.0): Administrator and the first user: Setup creates another account that is a member of Administrators; the built-in one cannot be removed',
    refs=['https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'])
# ACCT-PRIVGROUPS (1.35.0, R-542): Administrators was the only group looked at. Source: Active Directory security groups
# (Microsoft Learn): Backup Operators read and replace every file whatever its permissions, Hyper-V Administrators have
# complete access to Hyper-V, and all of them are empty by default; the groups of a PC have the same SIDs. Decision: a member
# of these two is a warning, members of the groups that open remote access are listed, since those are given on purpose.
chk('ACCT-PRIVGROUPS', 'ACCT', 'Members of the other powerful local groups (review)', 'Medium', ['T1098.007', 'T1078.003'],
    'Backup Operators can read and replace every file, and Hyper-V Administrators the disks of every virtual machine, without being administrators. Few people look there, so it is a good place to hide an account.',
    'No members in Backup Operators and Hyper-V Administrators; known members in the groups for remote access', 'All empty', 'None', 'Read-only. Take an account out with lusrmgr.msc or net localgroup.', N,
    eval_='Test-PlPrivilegedGroups', basis='VERIFIED: Active Directory security groups (Microsoft Learn): the rights and SIDs of these groups; INFERENCE: ADSI WinNT group enumeration', refs=['https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups'])
# Sources of ACCT-MINLEN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Client default 0; applies at the next change. Same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length;
#   query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('ACCT-MINLEN', 'ACCT', 'Minimum password length 14', 'Medium', ['T1110'],
    'Short passwords fall to online guessing and offline cracking.',
    'MinimumPasswordLength >= 14', '0', 'Low', 'Applies at the next password change. Domain accounts use the domain policy instead.', E,
    targets=[sp('MinimumPasswordLength', 14, cmp='ge', def_=0)], admin=True, basis='INFERENCE: CIS password policy' '. VERIFIED (1.35.0): Client default 0; applies at the next change: Same',
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length'])
# Sources of ACCT-COMPLEX, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off on stand-alone PCs; applies at the next change. Three character categories; no account name or parts of the full name.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements]
chk('ACCT-COMPLEX', 'ACCT', 'Password complexity required', 'Low', ['T1110'],
    'Complexity rules block the most common dictionary passwords.',
    'PasswordComplexity = 1', '0 on standalone machines', 'Low', 'Applies at the next password change.', E,
    targets=[sp('PasswordComplexity', 1, def_=0)], admin=True, basis='INFERENCE: CIS password policy' '. VERIFIED (1.35.0): Off on stand-alone PCs; applies at the next change: Three character categories; no account name or parts of the full name',
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements'])
# Sources of ACCT-LOCKOUT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 10 attempts, 10 minutes, counter 10 minutes. Same.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/account-lockout-policy; query on the test PC
#   (Windows 11 Enterprise 26H2, 26300.10251)]
# - only partly so in 1.34.0: Only new Windows 11 installs. Windows 11 22H2, and any new PC whose image had the updates of
#   October 11, 2022 before setup, so Windows 10 as well. PCs set up earlier keep their setting. [search extract of
#   https://support.microsoft.com/help/5020282 (page answers 403)]
# - Without that default there is no lockout. Threshold default 0, never locked.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-devicelock]
# ACCT-LOCKOUT, 1.35.0 (R-528): 15 minutes follow CIS; the Microsoft baseline has 10, which is also what new PCs get.
# The default is not one of new Windows 11 installs only: every PC set up from an image with the updates of October
# 11, 2022 has it, Windows 10 included (KB5020282). The built-in Administrator is locked only for network sign-ins,
# and only while "Allow Administrator account lockout" is on.
chk('ACCT-LOCKOUT', 'ACCT', 'Account lockout after 10 or fewer failed attempts', 'Medium', ['T1110.001', 'T1110.003'],
    'Without lockout, RDP/SMB password guessing against local accounts is unlimited.',
    'LockoutBadCount 1-10; LockoutDuration >= 15; ResetLockoutCount >= 15', '10 attempts / 10 minutes on a PC set up with the updates of October 2022 or later; before that no lockout (0)', 'Low', 'Locked-out users wait out the duration.', E,
    targets=[sp('LockoutBadCount', 10, cmp='range', ok=[1, 10], def_=10), sp('LockoutDuration', 15, cmp='ge', def_=10),
             sp('ResetLockoutCount', 15, cmp='ge', def_=10)], admin=True,
    basis='VERIFIED: Account lockout policy (Windows 11: 10 failed sign-ins by default, locked out for 10 minutes, counter reset after 10 minutes)', refs=[R_LOCKOUT])
# Sources of ACCT-INACTIVITY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - InactivityTimeoutSecs; not configured. Default 0, not enforced; range 0 to 599940 seconds.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions; name in
#   C:\Windows\System32\winlogon.exe and wsecedit.dll]
chk('ACCT-INACTIVITY', 'ACCT', 'Screen locks after 15 minutes of inactivity', 'Low', ['T1078'],
    'An unlocked, unattended session gives anyone at the keyboard the user\'s full access.',
    'InactivityTimeoutSecs 1-900', 'Not configured', 'Low', 'The session locks after idle time.', E,
    targets=[reg(HK_POL_SYS, 'InactivityTimeoutSecs', 900, eff=0, cmp='range', ok=[1, 900])], basis='INFERENCE: CIS "Interactive logon: Machine inactivity limit"' '. VERIFIED (1.35.0): InactivityTimeoutSecs; not configured: Default 0, not enforced; range 0 to 599940 seconds',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])
# Sources of ACCT-LASTUSER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 hides the last user; default 0. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
chk('ACCT-LASTUSER', 'ACCT', 'Last signed-in user name hidden', 'Low', ['T1087.001'],
    'Showing the last user name hands half of a credential to anyone at the logon screen.',
    'DontDisplayLastUserName = 1', 'Shown (0)', 'Low', 'Users must type their user name.', S,
    targets=[reg(HK_POL_SYS, 'DontDisplayLastUserName', 1, eff=0)], basis='INFERENCE: CIS "Interactive logon: Don\'t display last signed-in"' '. VERIFIED (1.35.0): 1 hides the last user; default 0: Same',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions'])

# =========================================================== PRIV
# Sources of PRIV-UAC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableLUA 1 is the default; a restart is needed. Same.
#   [https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/958053ae-5397-4f96-977f-b7700ee461ec;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
chk('PRIV-UAC', 'PRIV', 'User Account Control enabled', 'Critical', ['T1548.002'],
    'With UAC off, every admin process runs with a full token and any code an admin launches gets full system control silently.',
    'EnableLUA = 1', 'On (1)', 'Low', 'Restart required.', E,
    targets=[reg(HK_POL_SYS, 'EnableLUA', 1, def_=1, eff=1)], toggle='UAC on', reboot=True,
    basis='VERIFIED: MS-GPSB EnableLUA', refs=[R_GPSB])
# Sources of PRIV-UACADMIN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 credentials and 2 consent on the secure desktop, 5 default. Same.
#   [https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/341747f5-6b5d-4d30-85fc-fa1cc04038d4;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
# - was wrong in 1.34.0: New effect: remote-control tools cannot see or answer the prompt. The default 5 already prompts on
#   the secure desktop, and PromptOnSecureDesktop = 1 sends every prompt there.
#   [https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/341747f5-6b5d-4d30-85fc-fa1cc04038d4]
# PRIV-UACADMIN, 1.35.0 (R-528): the secure desktop is nothing new: the default 5 prompts there too. What changes is
# that the programs of Windows itself ask as well, which is what most UAC bypasses use ([MS-GPSB]
# ConsentPromptBehaviorAdmin).
chk('PRIV-UACADMIN', 'PRIV', 'UAC prompts administrators on the secure desktop', 'Medium', ['T1548.002'],
    'The default (5) auto-elevates Windows binaries, which is what most UAC bypasses exploit. Prompting for consent or credentials on every elevation closes that class.',
    'ConsentPromptBehaviorAdmin = 2 (consent on secure desktop) or 1 (credentials)', '5 (consent for non-Windows binaries)', 'Low', 'More elevation prompts for admins: the programs of Windows itself ask too. Not used while Administrator protection (PRIV-ADMINPROT) is on.', E,
    targets=[reg(HK_POL_SYS, 'ConsentPromptBehaviorAdmin', 2, def_=5, eff=5, cmp='in', ok=[1, 2])],
    basis='VERIFIED: UAC elevation prompt behavior policy', refs=[R_UACPROMPT])
# Sources of PRIV-UACUSER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 denies, 3 is the default. Same.
#   [https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/341747f5-6b5d-4d30-85fc-fa1cc04038d4;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
chk('PRIV-UACUSER', 'PRIV', 'UAC automatically denies elevation for standard users', 'Medium', ['T1548.002', 'T1056.002'],
    'Credential prompts in a standard user session can be spoofed to phish admin credentials. Denying elevation forces admins to use a separate session.',
    'ConsentPromptBehaviorUser = 0', '3 (prompt for credentials)', 'Medium', 'Standard users can no longer elevate over the shoulder.', S,
    targets=[reg(HK_POL_SYS, 'ConsentPromptBehaviorUser', 0, def_=3, eff=3)], basis='INFERENCE: Microsoft security baseline value' '. VERIFIED (1.35.0): 0 denies, 3 is the default: Same',
    refs=['https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/341747f5-6b5d-4d30-85fc-fa1cc04038d4', 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'])
# Sources of PRIV-UACSECURE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 is the default, all prompts on the secure desktop. Same.
#   [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
chk('PRIV-UACSECURE', 'PRIV', 'UAC uses the secure desktop', 'Medium', ['T1548.002'],
    'The secure desktop prevents other processes from driving or spoofing the elevation prompt.',
    'PromptOnSecureDesktop = 1', 'On (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_POL_SYS, 'PromptOnSecureDesktop', 1, def_=1, eff=1)], basis='INFERENCE: CIS UAC settings' '. VERIFIED (1.35.0): 1 is the default, all prompts on the secure desktop: Same',
    refs=['https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'])
# Sources of PRIV-UACBUILTIN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 turns Admin Approval Mode on for the built-in Administrator; default 0. Same.
#   [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
chk('PRIV-UACBUILTIN', 'PRIV', 'Admin Approval Mode for the built-in Administrator', 'Medium', ['T1548.002'],
    'Without it, the RID-500 account runs everything fully elevated with no prompt.',
    'FilterAdministratorToken = 1', '0', 'Low', 'The built-in Administrator gets UAC prompts.', E,
    targets=[reg(HK_POL_SYS, 'FilterAdministratorToken', 1, eff=0)], basis='INFERENCE: STIG V-253468 registry value' '. VERIFIED (1.35.0): 1 turns Admin Approval Mode on for the built-in Administrator; default 0: Same',
    refs=['https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'])
# Sources of PRIV-LATFP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Absent or 0 = filtered. Same.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction]
# - only partly so in 1.34.0: It covers all local accounts. Microsoft names three settings together: EnableLUA = 1,
#   FilterAdministratorToken = 1 for the built-in Administrator, LocalAccountTokenFilterPolicy = 0.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts]
# - only partly so in 1.34.0: Domain accounts are unaffected. True for the domain of the PC; administrators from another
#   domain are filtered as well.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting]
# PRIV-LATFP, 1.35.0 (R-528): Microsoft names three settings that belong together: this one, EnableLUA = 1 and
# FilterAdministratorToken = 1 for the built-in Administrator (Local accounts, Microsoft Learn). Administrators from
# another domain are filtered as well (about_Remote_Troubleshooting). Setting up WinRM can write 1 again (WsmRes.dll
# holds that message).
chk('PRIV-LATFP', 'PRIV', 'Remote UAC token filtering applies to local accounts', 'High', ['T1550.002', 'T1021.002'],
    'LocalAccountTokenFilterPolicy = 1 gives local admin accounts a full token over the network, so pass-the-hash with any local admin works against admin shares, WMI and services. Attackers set it to enable lateral movement.',
    'LocalAccountTokenFilterPolicy absent or 0', 'Absent (filtered)', 'Medium', 'Remote admin with local accounts (not accounts of the domain of this PC) loses elevation. The built-in Administrator is filtered only with PRIV-UACBUILTIN as well. Setting up WinRM can set the value to 1 again.', E,
    targets=[reg(HK_POL_SYS, 'LocalAccountTokenFilterPolicy', 0, eff=0)], toggle='Remote UAC filtering for local accounts',
    basis='INFERENCE: MS Security Guide "Apply UAC restrictions to local accounts on network logons"' '. VERIFIED (1.35.0): Absent or 0 = filtered: Same',
    refs=['https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction'])
# Sources of PRIV-ADMINPROT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - TypeOfAdminApprovalMode 1 default, 2 Administrator protection, restart. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - KB5120998, KB5124006, KB5127653 and their builds. Same.
#   [https://learn.microsoft.com/en-us/windows/release-health/resolved-issues-windows-11-26H1]
# - only partly so in 1.34.0: The updates of October 28, 2026 end the Remote Desktop error. For 24H2, 25H2 and 26H2 the fix is
#   KB5127936; Palisade names only the one for 26H1.
#   [https://learn.microsoft.com/en-us/windows/release-health/resolved-issues-windows-11-26H1]
# - only partly so in 1.34.0: Every elevation asks for Windows Hello or credentials. Default of
#   ConsentPromptBehaviorEnhancedAdmin is 1, credentials on the secure desktop; 2 asks for consent only.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions]
# - Registry value name. TypeOfAdminApprovalMode is in both files and in the registry; the INFERENCE can go.
#   [C:\Windows\System32\appinfo.dll, wsecedit.dll, query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# PRIV-ADMINPROT, 1.35.0 (R-528): two corrections. "Every elevation asks for Windows Hello or credentials" is the
# default of ConsentPromptBehaviorEnhancedAdmin (1); with 2 it is a click (Policy CSP LocalPoliciesSecurityOptions).
# And the update that ends the Remote Desktop error is KB5127936 on 24H2, 25H2 and 26H2 and KB5127653 on 26H1. With
# this on, PRIV-UACADMIN is not used.
chk('PRIV-ADMINPROT', 'PRIV', 'Administrator protection (Windows 11)', 'Medium', ['T1548.002'],
    'Administrator protection replaces split-token UAC with a separate isolated admin account and Windows Hello authorization for every elevation, which eliminates token-sharing UAC bypasses. It reached general availability in 2026 and is part of the 24H2-26H2 baselines.',
    'TypeOfAdminApprovalMode = 2', 'Legacy Admin Approval Mode', 'Medium',
    'Every elevation needs Windows Hello or credential authorization, and a program run as administrator runs as a separate account with its own profile, without the user\'s settings and sign-ins. Microsoft does not recommend it for devices managed with Windows LAPS, Cloud PCs, Azure Virtual Desktop session hosts or devices that depend on Hyper-V; test app compatibility first. On a PC people reach over Remote Desktop, install the updates of October 28, 2026 first (KB5127936, on 26H1 KB5127653): before them, users who are no administrators were refused (0xC000000D). It takes the place of ConsentPromptBehaviorAdmin (PRIV-UACADMIN). Restart required.', S,
    targets=[reg(HK_POL_SYS, 'TypeOfAdminApprovalMode', 2, eff=1)], reboot=True,
    applies={'minBuild': 26100, 'minUpdate': {'date': '2026-08-27', 'builds': [{'build': 26100, 'ubr': 9278, 'kb': 'KB5120998'}, {'build': 26200, 'ubr': 9278, 'kb': 'KB5120998'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 3086, 'kb': 'KB5124006'}]},
             'why': 'Administrator protection came to Windows 11 24H2 and 25H2 with the update of August 27, 2026, and to 26H1 with that of September 22, 2026; before it, Windows does not read the value.'},
    basis='VERIFIED: Policy CSP LocalPoliciesSecurityOptions UserAccountControl_TypeOfAdminApprovalMode (1 default legacy, 2 Administrator protection); Windows 11 26H2 security baseline; Administrator protection (Microsoft Learn): available with KB5120998 (26100.9278 and 26200.9278, August 27, 2026), off by default, and on 26H1 with KB5124006 (28000.3086, September 22, 2026), whose page also names the Remote Desktop problem and KB5127653 that ends it, on Home, Pro, Enterprise and Education; INFERENCE: registry value name from the 24H2 baseline GPO as quoted on the baseline post', refs=[R_BASE26, R_ADMINPROT, R_LSPCSP, R_ADMINPROTBLOG])
# PRIV-ADMINPROTREMOTE (1.35.0, R-544). Source: Policy CSP LocalPoliciesSecurityOptions and the security editor of Windows 11 26H2
# (EnableFullTokenForRemoteAuth 0: a remote sign-in gets no administrator rights, 1: as before). Decision: asked only where
# Administrator protection is on, as Windows reads it only then. RemoteAdminAllowList, the accounts left out, is the better way
# than 1 for a PC that needs remote administration, and is not judged.
chk('PRIV-ADMINPROTREMOTE', 'PRIV', 'Administrator protection covers remote sign-ins', 'Medium', ['T1548.002', 'T1021'],
    'With this value at 1, an administrator who signs in over the network keeps full rights, so a stolen password goes around Administrator protection.',
    'EnableFullTokenForRemoteAuth = 0', '0', 'Medium', 'Remote administration with a local administrator account stops working. Accounts that need it can be named in RemoteAdminAllowList instead.', S,
    targets=[reg(HK_POL_SYS, 'EnableFullTokenForRemoteAuth', 0, eff=0)],
    applies=dict(next(c for c in CHECKS if c['id'] == 'PRIV-ADMINPROT')['applies'], requiresFn='Test-PlAdminProtectionOn', requiresText='Administrator protection is not turned on on this PC, so this setting changes nothing.'),
    basis='VERIFIED: Policy CSP LocalPoliciesSecurityOptions; the name and the data in the security editor of Windows 11 26H2 (SecEdit, Reg Values)', refs=[R_LSPCSP])
# PRIV-PROFILEPATH (1.35.0, R-547). Source: UserProfiles.admx (Windows 10 2004 and later): "Enabling this setting can expose the
# system to security risks." Decision: Fail on 1 only.
# 1.36.0 (R-569): Windows 10 22H2 (19045.6466) does not have the policy. Its UserProfiles.admx lacks the name, and so do the
# 8,104 program files of Windows on that PC (fDisconnectOnLockLegacy, searched for with it, was found in termsrv.dll). The
# check passed there for a setting that does not exist. Decision: on Windows 10 the policy file of the PC tells.
chk('PRIV-PROFILEPATH', 'PRIV', 'User profiles stay in standard folders', 'Low', ['T1574', 'T1547.001'],
    'Windows runs programs and loads registry hives from a user profile. When unusual path formats are allowed, a profile can lead to a place somebody else controls.',
    'AllowNonStandardUserProfilePaths absent or 0', 'Absent (standard paths only)', 'Low', 'A program that keeps profiles under an unusual path stops working.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'AllowNonStandardUserProfilePaths', 0, eff=0)],
    applies={'minBuild': 19041, 'win10': {'minBuild': 19041, 'policy': {'file': 'UserProfiles.admx', 'name': 'AllowNonStandardUserProfilePaths'}}},
    basis='VERIFIED: UserProfiles.admx and .adml of Windows 11 26H2, which warn of it, and Policy CSP System', refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system'])
# Sources of PRIV-AIE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 in both hives lets any user install MSI packages as SYSTEM; absent = off. Same. [C:\Windows\PolicyDefinitions\MSI.admx]
chk('PRIV-AIE', 'PRIV', 'AlwaysInstallElevated disabled', 'Critical', ['T1548'],
    'With both HKLM and HKCU AlwaysInstallElevated = 1, any user can install an MSI as SYSTEM. It is a one-step privilege escalation.',
    'AlwaysInstallElevated absent or 0 (HKLM and HKCU)', 'Absent', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, eff=0),
             reg(r'HKCU\Software\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, eff=0)],
    basis='INFERENCE: Windows Installer policy')
# Sources of PRIV-MSIUSER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableUserControl 0 or absent = off. Same. [C:\Windows\PolicyDefinitions\MSI.admx]
chk('PRIV-MSIUSER', 'PRIV', 'Users cannot change Windows Installer options', 'Low', ['T1548'],
    'Stops users from overriding installer security options normally reserved for admins.',
    'EnableUserControl = 0', '0', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'EnableUserControl', 0, eff=0)], basis='INFERENCE: CIS Windows Installer')
# Sources of PRIV-UNQUOTED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - An unquoted path with spaces lets an earlier part of it run. c:\program.exe is tried before the longer names; the security
#   remarks warn about it.
#   [https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw]
# - Windows services are quoted. 281 services, none unquoted with a space in the path. [query on the test PC (Windows 11
#   Enterprise 26H2, 26300.10251)]
chk('PRIV-UNQUOTED', 'PRIV', 'No exploitable unquoted service paths', 'High', ['T1574.009'],
    'An unquoted service path containing spaces lets anyone who can write to an intermediate folder plant an executable that runs as the service account (often SYSTEM).',
    'All service image paths with spaces are quoted', 'Windows services are quoted; third-party installers sometimes are not', 'None',
    'Read-only. Quote the ImagePath in the service registry key.', N, eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: path-interception analysis in the inventory engine' '. VERIFIED (1.35.0): An unquoted path with spaces lets an earlier part of it run: c:\\program.exe is tried before the longer names; the security remarks warn about it',
    refs=['https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw'])
# Sources of PRIV-SVCACL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Service programs of Windows belong to TrustedInstaller. All 31 service programs under C:\Windows. [query on the test PC
#   (Windows 11 Enterprise 26H2, 26300.10251)]
chk('PRIV-SVCACL', 'PRIV', 'Service executables not writable by standard users', 'Critical', ['T1574.010'],
    'If a standard user can modify a service binary (or its DLL), they can replace it and run code as the service account at the next start.',
    'No service binary, and no DLL the service host runs for a service, grants write to Users/Authenticated Users/Everyone', 'Windows binaries are TrustedInstaller-owned', 'None',
    'Read-only. Fix the file ACL or reinstall the vendor software.', N, eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='INFERENCE: NTFS ACL inspection in the inventory engine')
# PRIV-SVCPERM (1.35.0, R-540): PRIV-SVCACL looks at the files of a service only. Who may change the service itself, or write to
# its key, names another program and gets it run, mostly as LocalSystem. Source: Service security and access rights (Microsoft
# Learn); ATT&CK T1574.011. The permissions are read from Services\<name>\Security: on Windows 11 26H2 they were the same as sc.exe
# sdshow gives in 20 of 20 services, and 20 of 20 without that value had the default of Windows. Reading them took 0.07 s, sc.exe
# 27 s.
chk('PRIV-SVCPERM', 'PRIV', 'Standard users cannot change services', 'Critical', ['T1574.011', 'T1543.003'],
    'A standard user who may change a service, or write to its registry key, can name another program for it. Windows then runs that program, mostly with full rights.',
    'No service, and no service key, gives write rights to Users/Authenticated Users/Everyone', 'Standard users can only look at services', 'None',
    'Read-only. Reinstall or update the software the service belongs to, or set its permissions with sc.exe sdset and in Registry Editor.', N, eval_='Test-PlServicePermissions', admin=True,
    basis='VERIFIED: Service security and access rights (Microsoft Learn); INFERENCE: Services\\<name>\\Security holds what the service manager uses (compared with sc.exe sdshow on Windows 11 26H2)', refs=['https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights'])
# Sources of PRIV-PATHACL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default PATH folders are protected. None of the five folders of Windows in PATH is writable for users. [query on the test
#   PC (Windows 11 Enterprise 26H2, 26300.10251)]
# - Users can create a missing folder. Authenticated Users may create folders in the root of C:. [icacls C:\ on the test PC]
chk('PRIV-PATHACL', 'PRIV', 'System PATH directories not writable by standard users', 'High', ['T1574.007', 'T1574.001'],
    'A user-writable directory in the machine PATH lets an attacker plant DLLs or executables that privileged processes load by name. An entry whose folder does not exist is as good when standard users can create it, as they can under C:\\.',
    'No machine PATH entry is writable by Users/Authenticated Users/Everyone, or missing where they can create it', 'Default PATH entries are protected', 'None',
    'Read-only. Remove the entry or fix the folder ACL.', N, eval_='Test-PlPathAcl', basis='INFERENCE: NTFS ACL inspection')
# Sources of PRIV-TASKACL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Windows tasks run protected programs. The programs of 153 SYSTEM tasks lie under C:\Windows, except MpCmdRun.exe in the
#   Defender platform folder under ProgramData. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('PRIV-TASKACL', 'PRIV', 'Privileged scheduled tasks do not run user-writable files', 'High', ['T1053.005', 'T1574.010'],
    'A SYSTEM or highest-privilege task whose executable or script lives in a user-writable path is a privilege escalation waiting to happen.',
    'Privileged tasks execute files only from protected locations', 'Windows tasks run protected binaries', 'None',
    'Read-only. Fix the task or the file ACL.', N, eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='INFERENCE: scheduled task principal and NTFS ACL inspection')
DEVMODE = (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock', 'AllowDevelopmentWithoutDevLicense')
DEVMODE_POL = (r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx', 'AllowDevelopmentWithoutDevLicense')
R_DEVMODE = 'https://learn.microsoft.com/en-us/windows/advanced-settings/developer-mode'
# Sources of PRIV-DEVMODE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AppModelUnlock\AllowDevelopmentWithoutDevLicense, 1 = on. Same; can become VERIFIED.
#   [https://learn.microsoft.com/en-us/windows/advanced-settings/developer-mode]
# - Symbolic links without elevation need Developer Mode. Same.
#   [https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createsymboliclinkw]
# - was wrong in 1.34.0: The title: unsigned app sideloading off. Sideloading of signed packages is on by default since 2004,
#   and unsigned packages install on Windows 11 with -AllowUnsigned without Developer Mode.
#   [https://learn.microsoft.com/en-us/windows/advanced-settings/developer-mode;
#   https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package]
# PRIV-DEVMODE, finding of 1.35.0 (R-472): the title promised "unsigned app sideloading off", which this value does not do:
# signed packages install without it since Windows 10 2004, and Windows 11 takes unsigned ones with -AllowUnsigned (Microsoft
# Learn). And the policy of the same name was not read (AppxPackageManager.admx), so a PC where the policy allows developer
# mode could pass.
chk('PRIV-DEVMODE', 'PRIV', 'Developer mode off', 'Low', ['T1553'],
    'Developer mode lets a program register app packages from a folder without a signature, lets every user create symbolic links, and can open Device Portal and SSH for remote tools.',
    'AllowDevelopmentWithoutDevLicense = 0', 'Off', 'Low', 'Breaks local app development workflows.', S,
    targets=[reg(DEVMODE[0], DEVMODE[1], 0, eff=0, policy=DEVMODE_POL), reg(DEVMODE_POL[0], DEVMODE_POL[1], 0, eff=0, local=DEVMODE)],
    basis='VERIFIED: Developer Mode features (Microsoft Learn) and AppxPackageManager.admx (policy AllowDevelopmentWithoutDevLicense); INFERENCE: the AppModelUnlock value is what Settings writes', refs=[R_DEVMODE])

# =========================================================== EXEC
# Sources of EXEC-PSV2, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Removed on 24H2 and later. Removed from 24H2 from August 2025 and from Server 2025 from September 2025.
#   [https://support.microsoft.com/help/5065506]
# - was wrong in 1.34.0: "powershell -Version 2" fails after the removal. On builds without the engine PowerShell prints that
#   2.0 is deprecated and starts 5.1; it does not fail. [https://support.microsoft.com/help/5065506; tested on query on the
#   test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# - no source found: The same command fails on older builds when the feature is off. No Microsoft page found, no older build
#   here.
# - no source found: The feature is on by default on older builds. No Microsoft page found that states it for 22H2 or 23H2.
# EXEC-PSV2, 1.35.0 (R-528): the effect said that "powershell -Version 2" fails. On 24H2 and later it starts Windows
# PowerShell 5.1 and says that 2.0 is deprecated (KB5065506, and tried on Windows 11 26H2), so only software that
# needs the behaviour of 2.0 breaks.
chk('EXEC-PSV2', 'EXEC', 'PowerShell 2.0 engine removed', 'High', ['T1689', 'T1059.001'],
    'powershell -Version 2 downgrades to an engine with no AMSI, no script block logging and no Constrained Language Mode, which is a well-known logging and AV bypass. Microsoft removed it from 24H2+ in August 2025.',
    'MicrosoftWindowsPowerShellV2Root disabled or absent', 'Removed on 24H2+; optional feature on older builds', 'Low', 'Only breaks software that hard-requires PowerShell 2.0.', E,
    targets=[feat('MicrosoftWindowsPowerShellV2Root'), feat('MicrosoftWindowsPowerShellV2')], toggle='PowerShell 2.0 off', admin=True, reboot=True,
    basis='VERIFIED: KB5065506 PowerShell 2.0 removal', refs=[R_PS2])
# Sources of EXEC-WSH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: Enabled = 0 under HKLM switches Windows Script Host off. Enabled, REG_DWORD, 0 under HKCU or
#   HKLM disables it; the value does not exist by default.
#   [https://learn.microsoft.com/en-us/previous-versions/tn-archive/ee198684(v=technet.10)]
# - was wrong in 1.34.0: With HKLM Enabled = 0 a user cannot switch it on again. The host reads IgnoreUserSettings from HKLM.
#   Unless that is non-zero, Enabled is taken from HKCU first and HKLM counts only when HKCU has no such value.
#   [C:\Windows\System32\cscript.exe (10.0.26100.4768, static disassembly, RVA 0x4a64 and 0x5300) and wscript.exe (RVA
#   0xa1f0)]
# - Independent report of the same behaviour (third party, pointer only). Describes HKCU overriding the HKLM value.
#   [https://seclists.org/fulldisclosure/2026/Mar/5]
# - The 32-bit host reads its own key under WOW6432Node. Both views of the key exist here, neither holds Enabled; the 32-bit
#   hosts hold the same strings. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251) and strings of
#   C:\Windows\SysWOW64\cscript.exe]
# EXEC-WSH, finding of 1.35.0 (R-441): Enabled = 0 under HKLM alone does not hold. cscript.exe and wscript.exe take Enabled
# from HKCU first, so any program of the user could write 1 there and run scripts again while the check passed.
# Proof, Windows 11 26H2 (26300.10251), cscript.exe with a script of one line: HKLM Enabled 0: blocked; and HKCU Enabled 1:
# it runs; and HKLM IgnoreUserSettings 1 (REG_DWORD or REG_SZ): blocked. No Microsoft page names IgnoreUserSettings.
# Decision: write and require it in both views. Reading HKCU instead would only see the user who runs the scan.
chk('EXEC-WSH', 'EXEC', 'Windows Script Host disabled', 'High', ['T1059.005', 'T1059.007', 'T1204.002'],
    'wscript/cscript execute .vbs/.js/.wsf payloads from phishing archives and are a staple of initial-access loaders.',
    'Enabled = 0 and IgnoreUserSettings = 1, for the 64-bit and the 32-bit script host', 'Enabled; a value of the user counts before the one of the PC', 'Medium', 'Breaks legacy .vbs logon scripts and some installers.', S,
    targets=[reg(p + r'\Microsoft\Windows Script Host\Settings', n, v, eff=e)
             for p in (r'HKLM\SOFTWARE', r'HKLM\SOFTWARE\WOW6432Node') for n, v, e in (('Enabled', 0, 1), ('IgnoreUserSettings', 1, 0))], toggle='Windows Script Host off',
    basis='VERIFIED: TechNet "Disabling Windows Script Host" (Enabled, REG_DWORD, 0 switches it off, under HKLM or HKCU) and a test on Windows 11 26H2 (HKCU Enabled = 1 overrides HKLM Enabled = 0 unless HKLM IgnoreUserSettings is 1); the 32-bit script host in SysWOW64 reads the same key under WOW6432Node, which Windows keeps apart (1.34.0)',
    refs=[R_WSHOFF])
# Sources of EXEC-SCRIPTASSOC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Defaults are WScript.exe and mshta.exe. VBSFile, VBEFile, JSFile, JSEFile, WSFFile, WSHFile open with WScript.exe; htafile
#   with SysWOW64\mshta.exe. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# - only partly so in 1.34.0: The HKLM value decides what a double-click does. HKCU\Software\Classes has priority over
#   HKLM\Software\Classes in the merged view. [https://learn.microsoft.com/en-us/windows/win32/sysinfo/hkey-classes-root-key]
# - no source found: A UserChoice entry overrides it too. No Microsoft source found.
# EXEC-SCRIPTASSOC, finding of 1.35.0 (R-476): a class or command under HKCU\Software\Classes wins over the one of the PC
# (Microsoft Learn, HKEY_CLASSES_ROOT), and needs no administrator, so a pass did not prove that a double-click opens Notepad.
# Decision: a warning that names the entry (Get-PlScriptAssocUser), as it may be the user's own editor. The menu entry "Open
# with Command Prompt" (verb Open2 of .js, .vbs and .wsf) still runs the script; the text says so.
chk('EXEC-SCRIPTASSOC', 'EXEC', 'Script file types open in Notepad when double-clicked', 'Medium', ['T1204.002', 'T1059.005', 'T1218.005'],
    'Phishing payloads (.js, .jse, .vbs, .vbe, .wsf, .wsh, .hta) depend on the user double-clicking them. Associating them with Notepad turns execution into display.',
    'Shell\\Open\\Command for JSFile, JSEFile, VBSFile, VBEFile, WSFFile, WSHFile, htafile = notepad', 'wscript.exe / mshta.exe', 'Medium',
    'Users can no longer launch these script types by double-click. Explicit "wscript file.vbs" still works.', S,
    targets=[reg(r'HKLM\SOFTWARE\Classes\%s\Shell\Open\Command' % cls, '', '"%SystemRoot%\\System32\\notepad.exe" "%1"',
                 type='ExpandString', eff=None, absentStatus='Fail', cmp='eqns')
             for cls in ('JSFile', 'JSEFile', 'VBSFile', 'VBEFile', 'WSFFile', 'WSHFile', 'htafile')], runtimeFn='Get-PlScriptAssocUser',
    basis='VERIFIED: HKEY_CLASSES_ROOT (the entries of the user win over those of the PC); INFERENCE: common hardening practice; original commands are journaled for exact rollback')
# Sources of EXEC-SMARTSCREEN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableSmartScreen = 1 turns it on; on when not configured, the user decides. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen;
#   C:\Windows\PolicyDefinitions\SmartScreen.admx]
# - The switch "Check apps and files" is SmartScreenEnabled under CurrentVersion\Explorer. Writes SmartScreenEnabled, REG_SZ,
#   "Warn" or "Off", under HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer.
#   [C:\Windows\System32\SystemSettingsAdminFlows.exe (static)]
chk('EXEC-SMARTSCREEN', 'EXEC', 'SmartScreen for apps and files enabled', 'High', ['T1204.002', 'T1553.005'],
    'SmartScreen checks downloaded executables against reputation and Mark-of-the-Web, warning on unknown or malicious files.',
    'EnableSmartScreen = 1, or no policy and "Check apps and files" on in Windows Security', 'On (warn) when not configured', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableSmartScreen', 1, eff=1, unsetFn='Get-PlSmartScreenLocal')],
    basis='VERIFIED: EnableSmartScreen, and that users decide while the policy is not configured (Policy CSP SmartScreen, available SmartScreen settings); INFERENCE: the switch "Check apps and files" of Windows Security is SmartScreenEnabled under SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer, and Off there is off', refs=[R_SMARTSCREENCSP, R_SMARTSCREENSET])
# Sources of EXEC-SMARTSCREENBLOCK, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - ShellSmartScreenLevel = Block removes "Run anyway". With "Warn and prevent bypass" the dialogs do not offer to run the
#   app. [C:\Windows\PolicyDefinitions\en-US\SmartScreen.adml]
# - Available from build 15063. Same. [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen]
# - only partly so in 1.34.0: New tools need an admin to unblock them. Removing the Zone.Identifier stream unblocks a file and
#   is the same operation as the Unblock button; the page names no administrator requirement. A user has full control over
#   files in the own profile (query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)).
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/unblock-file?view=powershell-7.6]
# - no source found: Whether the Unblock button shows by default. Microsoft contradicts itself: the ADML and CSP say hidden
#   when not configured, the support article says shown. [C:\Windows\PolicyDefinitions\en-US\AttachmentManager.adml; search
#   extract of
#   https://support.microsoft.com/en-gb/topic/information-about-the-attachment-manager-in-microsoft-windows-c48a4dcd-8de5-2af5-ee9b-cd795ae42738]
# EXEC-SMARTSCREENBLOCK, 1.35.0 (R-528): the text said that new tools need an administrator. A user can still unblock
# a file of their own (Unblock-File removes the Mark of the Web, and Microsoft names no right it needs), and
# SmartScreen does not look at it then. The value is an option of the policy EnableSmartScreen = 1 (SmartScreen.admx),
# so it counts only together with EXEC-SMARTSCREEN.
chk('EXEC-SMARTSCREENBLOCK', 'EXEC', 'SmartScreen warnings cannot be bypassed', 'Medium', ['T1204.002'],
    'In Warn mode users click "Run anyway"; Block mode removes the bypass for unknown or malicious files.',
    'ShellSmartScreenLevel = Block', 'Warn', 'Medium', 'SmartScreen no longer offers "Run anyway" for a downloaded program it does not know. It counts only while SmartScreen is on by policy (EXEC-SMARTSCREEN).', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'ShellSmartScreenLevel', 'Block', type='String', eff='Warn')], applies={'minBuild': 15063},
    basis='INFERENCE: Windows Defender SmartScreen policy (ShellSmartScreenLevel, Windows 10 1703 and later)')
# Sources of EXEC-EDGESS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - SmartScreenEnabled 1, on by default; Edge 77 and later. Same.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenenabled]
# - was wrong in 1.34.0: PreventSmartScreenPromptOverride covers sites and downloads. It covers warnings about sites.
#   Downloads are PreventSmartScreenPromptOverrideForFiles.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/preventsmartscreenpromptoverride]
# - no source found: Works on Entra ID joined PCs. The page names Active Directory join and Windows 10 Pro or Enterprise
#   enrolled for device management; Entra ID join is not named.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenenabled]
# EXEC-EDGESS, 1.35.0 (R-528): PreventSmartScreenPromptOverride covers warnings about sites; those about downloads are
# the policy of EXEC-EDGESSFILES (Microsoft Edge policy reference). The page names Active Directory and enrolled
# devices, and not Entra ID, so that part is an inference.
chk('EXEC-EDGESS', 'EXEC', 'Microsoft Edge SmartScreen enforced', 'Medium', ['T1189', 'T1566.002'],
    'Edge SmartScreen blocks phishing and malware sites and downloads; preventing override stops users clicking through warnings.',
    'Edge SmartScreenEnabled = 1, PreventSmartScreenPromptOverride = 1', 'On, override allowed', 'Low', 'Users cannot bypass SmartScreen warnings in Edge.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'SmartScreenEnabled', 1, eff=1),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'PreventSmartScreenPromptOverride', 1, eff=0)],
    applies={'managed': True, 'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT, 'why': 'Microsoft Edge ignores these two policies elsewhere; EXEC-SMARTSCREEN and EXEC-SMARTSCREENBLOCK cover SmartScreen in Windows itself.'},
    basis='VERIFIED: Microsoft Edge policy reference (SmartScreenEnabled and PreventSmartScreenPromptOverride are available only on Windows joined to Active Directory, or Pro and Enterprise enrolled for device management); INFERENCE: Microsoft Entra ID join, which that page does not name',
    refs=['https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies#smartscreenenabled'])
ATTACH_USER = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'
ATTACH_PC = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments'
# Sources of EXEC-MOTW, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Windows reads SaveZoneInformation from HKLM too. The reader asks HKLM first and HKCU only when HKLM has no value. HKLM 1
#   with HKCU 2 gives 1; HKLM 2 with HKCU 1 gives 2. [C:\Windows\System32\SHCore.dll (reader at RVA 0x4fbc), shdocvw.dll,
#   ieframe.dll; test with private registry hives]
# - 1 stops the mark. With HKCU = 1 no Zone.Identifier stream is written. The HKLM side was tested only in the reader, not end
#   to end. [end to end test with a private HKCU hive]
# - Absent = the mark is kept. Not configured keeps the zone information.
#   [C:\Windows\PolicyDefinitions\en-US\AttachmentManager.adml]
# EXEC-MOTW, 1.35.0 (R-536): Windows asks HKLM first and HKCU only while HKLM has no value (SHCore.dll of Windows 11 26H2,
# tried with private registry hives: HKLM 1 with HKCU 2 gives 1, HKLM 2 with HKCU 1 gives 2; with HKCU 1 alone no
# Zone.Identifier stream is written), although AttachmentManager.admx has the policy for users only. So HKLM = 2 with
# HKCU = 1 is safe and no longer fails: the two are a pair, HKLM the one that decides.
chk('EXEC-MOTW', 'EXEC', 'Downloaded files keep Mark-of-the-Web zone information', 'High', ['T1553.005'],
    'SaveZoneInformation = 1 stops Windows tagging downloads with Mark-of-the-Web, which silently disables SmartScreen, Office Protected View and macro blocking for those files.',
    'SaveZoneInformation absent or 2 (HKCU and HKLM)', 'Preserve (absent)', 'Low', 'No expected breakage.', E,
    targets=[reg(ATTACH_USER, 'SaveZoneInformation', None, eff=2, cmp='in', ok=[2], policy=(ATTACH_PC, 'SaveZoneInformation')),
             reg(ATTACH_PC, 'SaveZoneInformation', None, eff=2, cmp='in', ok=[2], local=(ATTACH_USER, 'SaveZoneInformation'))],
    basis='VERIFIED: AttachmentManager.admx and .adml (1 do not preserve, 2 preserve, not configured preserves) and a test on Windows 11 26H2 (HKLM is read first)')
# Sources of EXEC-AUTORUN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 255 switches AutoPlay off on all drives; NoAutorun 1; NoAutoplayfornonVolume 1. Same.
#   [C:\Windows\PolicyDefinitions\AutoPlay.admx; https://learn.microsoft.com/en-us/windows/win32/shell/autoplay-reg]
# - no source found: The default of NoDriveTypeAutoRun is 0x91. Sources disagree, and no default was found in
#   windows.storage.dll or shell32.dll. [search extract of archived TechNet cc959381 (0x95) and community answers (0x91)]
# EXEC-AUTORUN, 1.35.0 (R-528): the default 0x91 has no proof: an archived page of Microsoft gives 0x95, community
# answers 0x91, and no program of Windows 11 26H2 holds a number for it. Either way AutoPlay is on for removable
# drives, so the check fails when nothing is set. Explorer reads the values when it starts.
chk('EXEC-AUTORUN', 'EXEC', 'AutoRun and AutoPlay disabled', 'Medium', ['T1091'],
    'AutoRun/AutoPlay executes or offers content from inserted media and network locations, which spreads USB-borne malware.',
    'NoDriveTypeAutoRun = 255, NoAutorun = 1, NoAutoplayfornonVolume = 1', 'Not set: AutoPlay is on for removable drives', 'Low', 'Media no longer prompts with actions on insert. It counts when File Explorer starts the next time, at the latest at the next sign-in.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 255, eff=145),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun', 1, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoAutoplayfornonVolume', 1, eff=0)],
    toggle='AutoRun / AutoPlay off', basis='INFERENCE: CIS AutoPlay policies' '. VERIFIED (1.35.0): 255 switches AutoPlay off on all drives; NoAutorun 1; NoAutoplayfornonVolume 1: Same',
    refs=['https://learn.microsoft.com/en-us/windows/win32/shell/autoplay-reg'])
OFFICE_APPS = ('word', 'excel', 'powerpoint')
# The apps whose key of the internet macro policy a source gives (1.27.0); Project and Publisher have the policy too.
OFFICE_MACRO_APPS = OFFICE_APPS + ('access', 'visio')
R_STIG365 = 'https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/'
# Test-PlOfficeInstalled finds Microsoft 365 Apps (Click-to-Run) and the MSI Office of version 16.0.
# Finding of 1.35.0 (R-474): Microsoft 365 Apps for business takes policies for privacy and web apps only (Office applications
# service description). There these values were written, passed, and did nothing. Test-PlOfficePolicies tells it by the
# product ids of Click-to-Run (O365Business...); an Office whose edition cannot be told is judged as before.
NO_OFFICE = 'Microsoft Office (2016 or later) is not installed on this PC, or it is Microsoft 365 Apps for business, which does not follow these policies.'
NO_RECALL = 'Recall is not on this PC (Windows offers it on Copilot+ PCs only), so there is nothing to switch off.'
# Sources of EXEC-OFFICEMACRO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Seven apps have the policy; blocked by default in current Microsoft 365 Apps. Same.
#   [https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked]
# - no source found: Publisher key. office\16.0\publisher\security, from a third-party ADMX mirror only.
#   [https://admx-offsec-nl.pages.dev/policy/microsoftoffice/microsoft-publisher-2016/security/trust-center/block-macros-from-running-in-office-files-from-t/]
# - no source found: Project key. Not found.
chk('EXEC-OFFICEMACRO', 'EXEC', 'Office blocks macros in files from the internet', 'High', ['T1566.001', 'T1204.002'],
    'VBA macros in downloaded documents are a long-running initial-access vector. Current Microsoft 365 Apps block them by default, and the explicit policy makes that independent of channel and version.',
    'blockcontentexecutionfrominternet = 1 for Word, Excel, PowerPoint, Access and Visio', 'Blocked by default in current Microsoft 365 Apps; policy not set', 'Low',
    'Users cannot enable macros in internet-sourced files. Trusted locations or unblocking the file still work.', E,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, 'blockcontentexecutionfrominternet', 1, eff=None, absentStatus='Warn')
             for app in OFFICE_MACRO_APPS],
    applies={'requiresFn': 'Test-PlOfficePolicies', 'requiresText': NO_OFFICE},
    basis='VERIFIED: Office internet macro blocking (a policy for each of seven apps); the key and value of Word, Excel, PowerPoint, Access and Visio per the DISA STIGs for Word 2016 and Microsoft 365 Apps (V-71107, V-223336, V-223383, V-223280, V-223399). Project and Publisher are left out: no source gives their key',
    refs=[R_MACRO, R_STIG365 + 'V-223280', R_STIG365 + 'V-223399'])
# Sources of EXEC-OFFICEVBA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default is "disable with notification". Same.
#   [https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked]
# - no source found: 3 = signed only, 4 = all disabled. Only the STIG names 2, 3 and 4; no Microsoft page with the numbers
#   found. [search extract of DISA STIG Word 2016, stigviewer V-71089]
# EXEC-OFFICEVBA, 1.35.0 (R-528): the numbers 3 and 4 come from the DISA STIG; no page of Microsoft with them was
# found. The check reads Word, Excel and PowerPoint, the policy also exists for Access, Outlook, Project, Publisher
# and Visio.
chk('EXEC-OFFICEVBA', 'EXEC', 'Office VBA macros disabled except digitally signed', 'Medium', ['T1566.001', 'T1204.002'],
    'Restricting VBA to signed macros removes the user\'s ability to enable arbitrary macro code.',
    'VBAWarnings = 3 (signed only) or 4 (all disabled)', '2 (disable with notification)', 'High', 'Breaks unsigned business macros.', S,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, 'VBAWarnings', 3, eff=2, cmp='in', ok=[3, 4])
             for app in OFFICE_APPS],
    applies={'requiresFn': 'Test-PlOfficePolicies', 'requiresText': NO_OFFICE}, basis='INFERENCE: the values 2, 3 and 4 per the DISA STIG for Office; Microsoft lists the policy for Access, Outlook, Project, Publisher and Visio too, which are not read here' '. VERIFIED (1.35.0): Default is "disable with notification": Same',
    refs=['https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked'])

# =========================================================== LOG
HK_PSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
# Sources of LOG-SBL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Key, value name, DWORD 1 = on. The page gives the ScriptBlockLogging policy key and EnableScriptBlockLogging=1.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows]
# - Event 4104 in Microsoft-Windows-PowerShell/Operational. 4104 is the script block event, level Verbose. [Provider
#   Microsoft-Windows-PowerShell on the test PC (Get-WinEvent -ListProvider)]
# - Absent: only suspicious blocks are logged. Without the policy PowerShell logs blocks with suspicious content on its own;
#   setting the policy to Disabled (0) turns that off as well.
#   [https://devblogs.microsoft.com/powershell/powershell-the-blue-team/]
# - Microsoft recommends Protected Event Logging beyond diagnostics. Stated in the note on script block logging.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows]
# - Microsoft baseline level. Windows security baseline 25H2: script block logging Enabled, start/stop events not logged.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
chk('LOG-SBL', 'LOG', 'PowerShell script block logging on', 'High', ['T1059.001', 'T1027'],
    'Script block logging (event 4104) records deobfuscated PowerShell as it executes. It is the primary source for PowerShell detections.',
    'EnableScriptBlockLogging = 1', 'Off (only suspicious blocks are auto-logged)', 'Low', 'Increases PowerShell Operational log volume.', E,
    targets=[reg(HK_PSPOL + r'\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, eff=0)], toggle='PowerShell script block logging on',
    basis='INFERENCE: PowerShell Group Policy ScriptBlockLogging')
# Sources of LOG-PSMODULE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableModuleLogging=1 plus ModuleNames list with *. The policy needs a list of modules; * stands for all; the computer
#   policy wins over the user policy. [C:\Windows\PolicyDefinitions\en-US\PowerShellExecutionPolicy.adml]
# - Off by default. Not configured: the LogPipelineExecutionDetails property of each module decides, which is False by
#   default. [C:\Windows\PolicyDefinitions\en-US\PowerShellExecutionPolicy.adml]
# - Event 4103. 4103 is the pipeline execution / module logging event. [Provider Microsoft-Windows-PowerShell on the test PC;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection]
chk('LOG-PSMODULE', 'LOG', 'PowerShell module logging on', 'Low', ['T1059.001'],
    'Module logging (event 4103) records pipeline execution details, including parameter values.',
    'EnableModuleLogging = 1 with ModuleNames *', 'Off', 'Low', 'Noticeable log volume on admin workstations.', S,
    targets=[reg(HK_PSPOL + r'\ModuleLogging', 'EnableModuleLogging', 1, eff=0),
             reg(HK_PSPOL + r'\ModuleLogging\ModuleNames', '*', '*', type='String', eff=None, absentStatus='Fail')],
    basis='INFERENCE: PowerShell Group Policy ModuleLogging')
# Sources of LOG-CMDLINE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Key, value and type; not enabled by default; stored in clear text, visible to anyone who can read Security events. All
#   stated there, also the policy path.
#   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing]
# - Same text in the policy shipped with Windows. Enabled: command line of every process logged in plain text in event 4688.
#   [C:\Windows\PolicyDefinitions\en-US\AuditSettings.adml]
# - Microsoft baseline. Include command line in process creation events: Enabled.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
chk('LOG-CMDLINE', 'LOG', 'Process command lines included in event 4688', 'High', ['T1059', 'T1218'],
    'Without command lines, process-creation auditing shows only image names, which is useless for detecting LOLBin abuse.',
    'ProcessCreationIncludeCmdLine_Enabled = 1', '0', 'Low', 'Command lines can contain secrets; restrict Security log access.', E,
    targets=[reg(HK_POL_SYS + r'\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 1, eff=0)], toggle='Process command-line auditing on',
    basis='INFERENCE: "Include command line in process creation events" policy', refs=[R_AUDPROC])
# Sources of LOG-SCENOLEGACY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - REG_DWORD boolean under Control\Lsa. Registered as type 4 (REG_DWORD), shown as boolean. [C:\Windows\inf\sceregvl.inf]
# - Enabled when absent on clients. Effective client default Enabled; no restart needed; the text of Windows itself also gives
#   Enabled as default.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override
#   ; C:\Windows\System32\en-US\wsecedit.dll.mui string 2045]
chk('LOG-SCENOLEGACY', 'LOG', 'Advanced audit policy overrides legacy categories', 'Low', ['T1685.001'],
    'If this is turned off, legacy category-level audit settings can silently override the subcategory settings below, which an attacker or a stale GPO can use to switch auditing off.',
    'SCENoApplyLegacyAuditPolicy = 1 (or not set)', 'Enabled (effective default on client computers)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'SCENoApplyLegacyAuditPolicy', 1, eff=1)],
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override'],
    basis='VERIFIED: Microsoft Learn security policy reference (effective default Enabled on client computers)')

G = '-69AE-11D9-BED3-505054503030}'
# 1.35.0 (R-528), against Microsoft's page of each subcategory (threat-protection/auditing) and the baseline 25H2:
# 4740 (account locked out) is written by User Account Management, not by Account Lockout, which gives 4625 only.
# Sensitive Privilege Use: Success and Failure is what CIS and the page of the subcategory ask for; the baseline has Success
# alone since 25H2. Both stay, as a use that failed is what an attacker without the right leaves; the volume is High.
# Authorization Policy Change and IPsec Driver are not in the Microsoft baseline: they come from CIS and from the Audit
# Policy Recommendations. System Integrity and Other System Events are on by default (Success and Failure).
AUD_GROUPS = [
    # Sources of LOG-AUD-ACCTLOGON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - Event 4776; low volume on workstations; for local accounts the test PC is the authority. As stated.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-credential-validation]
    # - Default on clients. Credential Validation: No Auditing on a Windows client.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    # - Success and Failure. Microsoft baseline 25H2 sets Success+Failure.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('LOG-AUD-ACCTLOGON', 'Audit: credential validation', ['T1110', 'T1078'],
     'Credential validation events (4776) show password spraying and NTLM authentication against local accounts.',
     [('{0CCE923F' + G, 'Credential Validation', 3)]),
    # Sources of LOG-AUD-ACCTMGMT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4720 (user created), 4732 (member added). Listed; volume Low for both.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-user-account-management
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management]
    # - Success / Success+Failure. Baseline 25H2: Security Group Management Success, User Account Management Success+Failure.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    # - Default. User Account Management Success by default. Security Group Management reads Success on the test PC, the Learn
    #   table leaves it blank.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    ('LOG-AUD-ACCTMGMT', 'Audit: account and group management', ['T1136.001', 'T1098'],
     'Account and group change events (4720, 4732...) catch backdoor accounts and privilege grants.',
     [('{0CCE9237' + G, 'Security Group Management', 1), ('{0CCE9235' + G, 'User Account Management', 3)]),
    # Sources of LOG-AUD-TRACKING, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4688 and 6416. As stated.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-creation
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-pnp-activity]
    # - only partly so in 1.34.0: "Microsoft rates process creation volume as low to medium". Low to medium stands there, but
    #   the page of the subcategory rates it Medium to High:
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-creation.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing]
    # - Default. No Auditing for both.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    # - Success for both. Baseline 25H2 sets Success for both.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('LOG-AUD-TRACKING', 'Audit: process creation and PnP', ['T1059', 'T1200'],
     'Process creation (4688) is the backbone of endpoint detection when no EDR or Sysmon is present. PnP events record device insertion.',
     [('{0CCE922B' + G, 'Process Creation', 1), ('{0CCE9248' + G, 'Plug and Play Events', 1)]),
    # Sources of LOG-AUD-LOGON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4624, 4625, 4672. 4624/4625/4648 in Logon, 4672 in Special Logon.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-special-logon]
    # - was wrong in 1.34.0: 4740 comes from this check. 4740 (account locked out) is written by User Account Management,
    #   which this check does not set; Account Lockout only gives 4625:
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-account-lockout.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-user-account-management]
    # - Levels. Baseline 25H2: Logon S+F, Account Lockout F, Group Membership S, Special Logon S, Other Logon/Logoff S+F.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    # - Default. Logon S+F (since Windows 10 1809, before only Success), Logoff S, Account Lockout S, Special Logon S; Other
    #   Logon/Logoff and Group Membership not audited.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    ('LOG-AUD-LOGON', 'Audit: logon, logoff, lockout and special logons', ['T1078', 'T1110', 'T1021'],
     'Logon events (4624, 4625, 4672) are required to trace lateral movement and brute force. The lockout itself (4740) is written by LOG-AUD-ACCTMGMT.',
     [('{0CCE9215' + G, 'Logon', 3), ('{0CCE9216' + G, 'Logoff', 1), ('{0CCE9217' + G, 'Account Lockout', 2),
      ('{0CCE921B' + G, 'Special Logon', 1), ('{0CCE921C' + G, 'Other Logon/Logoff Events', 3), ('{0CCE9249' + G, 'Group Membership', 1)]),
    # Sources of LOG-AUD-OBJECT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4698-4702 in Other Object Access; removable storage needs no SACL; detailed share failures low on workstations, high
    #   on file servers. As stated.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-other-object-access-events
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-removable-storage
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-detailed-file-share]
    # - Levels. Baseline 25H2 has the same four levels.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    # - Default. No Auditing for all four.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    ('LOG-AUD-OBJECT', 'Audit: removable storage, shares and other object access', ['T1052', 'T1039', 'T1053.005'],
     'Covers removable-media file access, share access and "Other Object Access" (scheduled task create/modify 4698-4702).',
     [('{0CCE9245' + G, 'Removable Storage', 3), ('{0CCE9227' + G, 'Other Object Access Events', 3),
      ('{0CCE9244' + G, 'Detailed File Share', 2), ('{0CCE9224' + G, 'File Share', 3)]),
    # Sources of LOG-AUD-POLICY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4719, 4704. As stated.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-audit-policy-change
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-authorization-policy-change]
    # - was wrong in 1.34.0: "Mostly low volume". Authorization Policy Change is rated Medium to High and MPSSVC Medium; only
    #   Authentication Policy Change is Low.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-authorization-policy-change
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-mpssvc-rule-level-policy-change]
    # - only partly so in 1.34.0: 4703 frequent "on Windows 10". The statement holds from Windows 10 on, so also for Windows
    #   11; for programs that adjust token privileges Microsoft does not recommend Success here.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4703
    #   ;
    #   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-authorization-policy-change]
    # - only partly so in 1.34.0: Baseline. Baseline 25H2 sets Audit Policy, Authentication Policy and MPSSVC like this check,
    #   but does not list Authorization Policy Change at all.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('LOG-AUD-POLICY', 'Audit: audit, authentication and firewall policy changes', ['T1685.001', 'T1686.003'],
     'Policy change events catch attackers disabling auditing (4719), granting user rights (4704) or changing firewall rules (MPSSVC).',
     [('{0CCE922F' + G, 'Audit Policy Change', 1), ('{0CCE9230' + G, 'Authentication Policy Change', 1),
      ('{0CCE9231' + G, 'Authorization Policy Change', 1), ('{0CCE9232' + G, 'MPSSVC Rule-Level Policy Change', 3)]),
    # Sources of LOG-AUD-PRIV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4673/4674, SeDebug and SeTcb. Both privileges are in the list.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-sensitive-privilege-use]
    # - only partly so in 1.34.0: "Can be noisy". Event volume is rated High.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-sensitive-privilege-use]
    # - was wrong in 1.34.0: "levels follow CIS/MS baseline". Current Microsoft baseline (25H2) sets only Success;
    #   Success+Failure was the older baseline and is still CIS and the recommendation of the subcategory page.
    #   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
    ('LOG-AUD-PRIV', 'Audit: sensitive privilege use', ['T1134'],
     'Sensitive privilege use (4673/4674) surfaces SeDebug and SeTcb usage.',
     [('{0CCE9228' + G, 'Sensitive Privilege Use', 3)]),
    # Sources of LOG-AUD-SYSTEM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
    # - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
    #   /subcategory:* /v on the test PC (Windows 11 26H2)]
    # - 4697, LSA packages (4610, 4611, 4614, 4622). As stated; volume Low.
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-system-extension]
    # - was wrong in 1.34.0: "adds events such as code integrity failures". System Integrity (5038, 6281) and Other System
    #   Events are Success+Failure by default and Security State Change is Success, so these events are written already.
    #   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
    #   ; auditpol /get on the test PC]
    # - only partly so in 1.34.0: "Low volume". IPsec Driver is rated Medium and the page gives no recommendation for
    #   workstations; it is not in the Microsoft baseline 25H2 either
    #   (https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings).
    #   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-ipsec-driver]
    ('LOG-AUD-SYSTEM', 'Audit: system integrity and security extensions', ['T1543.003', 'T1547.002', 'T1685.005'],
     'Captures security system extensions (4697 service installs, LSA packages), integrity failures and security state changes.',
     [('{0CCE9210' + G, 'Security State Change', 1), ('{0CCE9211' + G, 'Security System Extension', 1),
      ('{0CCE9212' + G, 'System Integrity', 3), ('{0CCE9214' + G, 'Other System Events', 3), ('{0CCE9213' + G, 'IPsec Driver', 3)]),
]
for aid, title, att, risk, subs in AUD_GROUPS:
    chk(aid, 'LOG', title, 'Medium', att, risk,
        '; '.join('%s: %s' % (s, {1: 'Success', 2: 'Failure', 3: 'Success and Failure'}[v]) for _, s, v in subs),
        'Varies by subcategory (Windows client defaults audit only a subset)', 'Low',
        'Increases Security log volume. Size the Security log accordingly.', E,
        targets=[aud(g, s, v) for g, s, v in subs], admin=True,
        basis='VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)',
        refs=[R_AUDGUID, R_AUDCONST])

# Sources of LOG-SIZESEC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default 20,480 KB. 20,971,520 bytes in all three. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-eventlog_10.0.26100.* ; C:\Windows\inf\defltbase.inf ; wevtutil gl
#   Security]
# - 196,608 KB. The Microsoft security baseline (25H2) sets exactly 196608 KB.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
# - no source found: "rolls over in hours on a busy host". No source found.
chk('LOG-SIZESEC', 'LOG', 'Security event log at least 192 MB', 'Medium', ['T1685.005'],
    'A 20 MB Security log rolls over in hours on a busy host, so the evidence is gone before anyone looks.',
    'Maximum size >= 196,608 KB', '20,480 KB', 'Low', 'Uses more disk.', E,
    targets=[evl('Security', 201326592)], admin=True, basis='INFERENCE: CIS event log size recommendations' '. VERIFIED (1.35.0): The Microsoft security baseline (25H2) sets exactly 196608 KB',
    refs=['https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings'])
# Sources of LOG-SIZESYS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default 20,480 KB for both. 20,971,520 bytes. The policy CSP page says 1 MB for Application, which the test PC and the
#   manifest contradict. [Decoded manifest C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-eventlog_10.0.26100.* ;
#   C:\Windows\inf\defltbase.inf ; wevtutil gl]
# - 32,768 KB. Microsoft baseline: 32768 KB for Application and System.
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings]
chk('LOG-SIZESYS', 'LOG', 'System and Application logs at least 32 MB', 'Low', ['T1685.005'],
    'Larger System/Application logs keep service-install (7045) and application-crash history long enough to investigate.',
    'Maximum size >= 32,768 KB', '20,480 KB', 'Low', 'Uses more disk.', E,
    targets=[evl('System', 33554432), evl('Application', 33554432)], admin=True, basis='INFERENCE: CIS event log size recommendations' '. VERIFIED (1.35.0): Microsoft baseline: 32768 KB for Application and System',
    refs=['https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings'])
# Sources of LOG-SIZEPS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default 15,360 KB. 15,728,640 bytes.
#   [HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-PowerShell/Operational (MaxSize) ;
#   wevtutil gl]
# - no source found: 64 MB recommended. No Microsoft source for this figure; it is the choice of the project.
chk('LOG-SIZEPS', 'LOG', 'PowerShell Operational log at least 64 MB', 'Low', ['T1059.001', 'T1685.005'],
    'Script block logging fills the default 15 MB PowerShell log quickly.',
    'Maximum size >= 65,536 KB', '15,360 KB', 'Low', 'Uses more disk.', S,
    targets=[evl('Microsoft-Windows-PowerShell/Operational', 67108864)], admin=True, basis='INFERENCE: operational sizing guidance')
# Sources of LOG-SIZEWMI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Event 5861 records a new permanent subscription. 5861 is defined with Namespace, Eventfilter, Consumer and PossibleCause;
#   the Q&A thread confirms it is written when the binding is created. [Provider Microsoft-Windows-WMI-Activity on the test
#   PC; pointer: https://learn.microsoft.com/en-us/answers/questions/5690768/]
# - was wrong in 1.34.0: refs: tracing-wmi-activity. The page covers only the Trace channel and never mentions 5861.
#   [https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity]
# - only partly so in 1.34.0: Default 1,024 KB. 1,052,672 bytes = 1,028 KB. [wevtutil gl
#   Microsoft-Windows-WMI-Activity/Operational on the test PC]
# - no source found: "about one day" / "for weeks". Own measurement on one PC; no source for either.
# LOG-SIZEWMI, 1.35.0 (R-528): the page that was cited describes the Trace channel and never names event 5861. The
# event is defined by the provider in Windows (wevtutil gp Microsoft-Windows-WMI-Activity /ge). The default is
# 1,052,672 bytes. How long 16 MB last is an estimate from the one day that 1 MB held.
chk('LOG-SIZEWMI', 'LOG', 'WMI-Activity Operational log at least 16 MB', 'Low', ['T1546.003', 'T1685.005'],
    'Event 5861 of this log records each new permanent WMI event subscription, in any namespace: the trace a WMI backdoor leaves. At its default 1 MB the log held about one day on the Windows 11 test PC, so the event is gone before anyone looks.',
    'Maximum size >= 16,384 KB', '1,028 KB', 'Low', 'Uses more disk.', S,
    targets=[evl('Microsoft-Windows-WMI-Activity/Operational', 16777216)], admin=True,
    basis='INFERENCE: measured on the Windows 11 test PC (1 MB, 1,310 records, about one day); event 5861 per the event definitions of the provider Microsoft-Windows-WMI-Activity in Windows; LOG-CHANNELS keeps the log on',
    refs=['https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity'])
# Sources of LOG-SYSMON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off by default, feature name, then sysmon -i, remove the Sysinternals version first. All stated.
#   [https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon ;
#   https://support.microsoft.com/help/5077241]
# - only partly so in 1.34.0: "Windows 11 24H2 and later have Sysmon as an optional feature". Came with KB5077241 of February
#   24, 2026 (26100.7922, 26200.7922); a 24H2 or 25H2 PC below that build has no such feature.
#   [https://support.microsoft.com/help/5077241]
# - only partly so in 1.34.0: "Checks whether Sysmon is installed and running". The feature creates its service with
#   start=disabled until sysmon -i ran, and the function reports Present as soon as the service exists. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-onecore-b..ools-sysmon-service_10.0.26100.10068 ; src\40_eval.ps1
#   Test-PlSysmon]
chk('LOG-SYSMON', 'LOG', 'Sysmon telemetry present', 'Info', ['T1059', 'T1055'],
    'Sysmon adds process, network, image-load and registry telemetry that native auditing lacks. Palisade reports only whether it is present.',
    'Sysmon installed with a maintained config', 'Not installed', 'None', 'Informational. Windows 11 has Sysmon as an optional feature from the update of February 24, 2026 on (KB5077241, 26100.7922 and 26200.7922), off by default (Enable-WindowsOptionalFeature -Online -FeatureName Sysmon, then sysmon -i). Remove the download from Sysinternals first: the two do not run beside each other.', N, eval_='Test-PlSysmon', info=True,
    basis='INFERENCE: Sysmon service/driver names; VERIFIED: How to enable Sysmon (the optional feature, off by default, and that the standalone version has to go first)', refs=[R_SYSMONFEAT])

# =========================================================== PLAT
# Sources of PLAT-SECUREBOOT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - no source found: On by default for Windows 11-certified hardware. The requirement is UEFI and "Secure Boot capable"; no
#   page found that says it is on. [https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements]
# - Unsigned loaders and option ROMs are refused. firmware checks UEFI drivers, EFI applications and the OS.
#   [https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot]
# - no source found: SecureBoot\State UEFISecureBootEnabled. key absent here; no Microsoft page found; stays INFERENCE.
#   [read-only query of the test PC (VM)]
# PLAT-SECUREBOOT, 1.35.0 (R-528): Windows 11 asks for a PC that is capable of Secure Boot, not for one that has it on
# (Windows 11 requirements, Microsoft Learn).
chk('PLAT-SECUREBOOT', 'PLAT', 'UEFI Secure Boot enabled', 'High', ['T1542.003', 'T1542.001'],
    'Secure Boot stops unsigned bootloaders and bootkits (BlackLotus-class) from loading before the OS and its defenses.',
    'Secure Boot on', 'Windows 11 requires a PC that is capable of it; whether it is on is the choice of the maker', 'None', 'Read-only. Enable in UEFI firmware settings.', N,
    vmNote='Secure Boot is a setting of the virtual machine on its host: UEFI firmware (Hyper-V generation 2, OVMF on QEMU and KVM) with Secure Boot on. A machine that boots through a BIOS cannot have it without being created again.',
    eval_='Test-PlSecureBoot', basis='INFERENCE: SecureBoot\\State UEFISecureBootEnabled value')
# Sources of PLAT-TPM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - TPM 2.0 required by Windows 11. TPM version 2.0.
#   [https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements]
# - Clearing loses keys. keys and the data they protect are lost (virtual smart card, sign-in PIN).
#   [https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/initialize-and-configure-ownership-of-the-tpm]
chk('PLAT-TPM', 'PLAT', 'TPM present and ready', 'Medium', ['T1542'],
    'The TPM anchors BitLocker, Credential Guard, Windows Hello and measured boot.',
    'TPM 2.0 enabled and activated', 'Required by Windows 11', 'None', 'Read-only (firmware).', N, eval_='Test-PlTpm', admin=True,
    vmNote='A virtual machine gets its TPM from its host: a virtual TPM switched on in the settings of the machine.',
    basis='INFERENCE: Win32_Tpm (root\\CIMV2\\Security\\MicrosoftTpm)' '. VERIFIED (1.35.0): TPM 2.0 required by Windows 11: TPM version 2.0; Clearing loses keys: keys and the data they protect are lost (virtual smart card, sign-in PIN)',
    refs=['https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements', 'https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/initialize-and-configure-ownership-of-the-tpm'])
# Sources of PLAT-VBS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Status 0/1/2. 2 = enabled and running.
#   [https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity]
chk('PLAT-VBS', 'PLAT', 'Virtualization-based security running', 'Medium', ['T1003.001', 'T1068'],
    'VBS hosts Credential Guard and memory integrity in a hypervisor-isolated environment the kernel cannot tamper with.',
    'VirtualizationBasedSecurityStatus = 2 (running)', 'Running on many new Windows 11 devices', 'None', 'Read-only; enabled by HVCI or Credential Guard below.', N,
    eval_='Test-PlVbs', basis='VERIFIED: Enable memory integrity (Win32_DeviceGuard fields)', refs=[R_HVCI], vmNote='VBS in a virtual machine depends on what its host gives it: UEFI firmware with Secure Boot, a virtual TPM, and virtualization-based security for guests (nested virtualization on some hosts). Check the settings of the virtual machine on its host.')
# Sources of PLAT-HVCI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Values and restart. DeviceGuard EnableVirtualizationBasedSecurity = 1 and Scenarios\HypervisorEnforcedCodeIntegrity
#   Enabled = 1.
#   [https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity]
# - Kaby Lake / Zen 2. older CPUs emulate it and lose more.
#   [https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity]
# - On by default on many new PCs; updates from October 2026. clean installs on 8th-gen Intel / Zen 2, 8 GB RAM, 64 GB SSD,
#   compatible drivers; staged rollout to existing PCs; explicit settings are kept.
#   [https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement ;
#   https://techcommunity.microsoft.com/blog/windows-itpro-blog/expanding-memory-integrity-protection-across-windows-devices/4551984]
chk('PLAT-HVCI', 'PLAT', 'Memory integrity (HVCI) enabled', 'High', ['T1068', 'T1014', 'T1543.003'],
    'HVCI enforces kernel code integrity from the hypervisor, which blocks unsigned and many vulnerable drivers and kernel code injection.',
    'HypervisorEnforcedCodeIntegrity Enabled = 1 and running', 'On for many new Windows 11 installs on capable hardware', 'Medium',
    'Incompatible drivers fail to load (check Windows Security > Core isolation for the list). Restart required.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity', 'Enabled', 1, eff=0, noDefault=True, off=0),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity', 1, eff=0, noDefault=True)],
    toggle='Memory integrity (HVCI) on', reboot=True, runtimeFn='Get-PlHvciRuntime', runtimeDefault=True,
    basis='VERIFIED: Enable memory integrity (registry method); OEM enablement (a PC that comes with it on has Enabled = 1 and no EnableVirtualizationBasedSecurity) and the Windows IT Pro blog (updates turn it on from October 2026), so a PC where it runs passes when a value is only not set', refs=[R_HVCI, R_HVCIOEM, R_HVCIAUTO])
# Sources of PLAT-CG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - LsaCfgFlags 1/2, Enterprise/Education, default from 22H2 without lock. as claimed.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/ ;
#   https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure]
# - Lost sign-on (NTLMv1, MS-CHAPv2, Digest, CredSSP), unconstrained delegation, DES, saved RDP credentials. as claimed.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues]
chk('PLAT-CG', 'PLAT', 'Credential Guard running', 'High', ['T1003.001', 'T1550.002', 'T1550.003'],
    'Credential Guard isolates NTLM hashes and Kerberos TGTs in VBS, so dumping LSASS no longer yields reusable domain credentials.',
    'LsaCfgFlags = 1 or 2 and running, or not set and running by default', 'On by default from Windows 11 22H2 on Enterprise/Education devices that meet the requirements (Microsoft\'s overview says domain-joined)', 'Medium',
    'Blocks NTLMv1, MS-CHAPv2 (PEAP), unconstrained delegation and saved domain credentials in some apps. Restart required.', S,
    targets=[reg(HK_LSA, 'LsaCfgFlags', 2, eff=None, cmp='in', ok=[1, 2], absentStatus='Warn', noDefault=True),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity', 1, eff=0, noDefault=True)],
    reboot=True, runtimeFn='Get-PlCredGuardRuntime', runtimeDefault=True, vmNote='VBS in a virtual machine depends on what its host gives it: UEFI firmware with Secure Boot, a virtual TPM, and virtualization-based security for guests (nested virtualization on some hosts). Check the settings of the virtual machine on its host.', applies={'families': ['Enterprise', 'Education', 'LTSC']},
    basis='VERIFIED: Configure Credential Guard (LsaCfgFlags 1 UEFI lock, 2 no lock; Enterprise/Education only; on by default from Windows 11 22H2 on devices that meet the requirements, without UEFI lock; explicitly configured values overwrite the default after a restart)', refs=[R_CG, R_CGCFG])
# Sources of PLAT-VDB, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value name. both hold the string VulnerableDriverBlocklistEnable; so the boot loader reads it. Basis can be VERIFIED from
#   Windows files. [C:\Windows\System32\winload.efi and winload.exe]
# - On by default from 22H2. as claimed. [https://support.microsoft.com/help/5020779 ;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules]
# - only partly so in 1.34.0: Before 22H2 enforced only with memory integrity. also in S mode (and with Smart App Control on
#   22H2+). [https://support.microsoft.com/help/5020779 ;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules]
# PLAT-VDB, 1.35.0 (R-528): before 22H2 the list is enforced in S mode too, and from 22H2 also with Smart App Control
# on, whatever this value says (KB5020779, Microsoft recommended driver block rules).
chk('PLAT-VDB', 'PLAT', 'Microsoft vulnerable driver blocklist enabled', 'High', ['T1068', 'T1014'],
    'Blocks known-vulnerable signed drivers that BYOVD attacks load to kill EDR or gain kernel code execution.',
    'VulnerableDriverBlocklistEnable = 1', 'On by default from Windows 11 22H2', 'Low', 'Rarely blocks an old hardware driver. Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable', 1, eff=1,
                 noDefault=True, off=0)],
    toggle='Vulnerable driver blocklist on', reboot=True,
    applies={'minBuild': 22621, 'why': 'On this release the blocklist is enforced only while memory integrity (HVCI) or S mode is on; see PLAT-HVCI.'},
    basis='VERIFIED: KB5020779 (on by default from 22H2); value name corroborated by Microsoft Q&A', refs=[R_VDB_KB, R_VDB])
# Sources of PLAT-SAC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - VerifiedAndReputablePolicyState 0/1/2. 0 off, 1 on, 2 evaluation.
#   [https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/test-your-app-with-smart-app-control]
# - Can be turned on again since March 26, 2026. KB5079391 for 26100/26200.8116, rolled out gradually; 26H2 continues that
#   code. [https://support.microsoft.com/help/5079391]
chk('PLAT-SAC', 'PLAT', 'Smart App Control state', 'Info', ['T1204.002'],
    'Smart App Control is consumer application control: only known-good or signed apps run.',
    'On (1) where usable', 'Evaluation on clean installs', 'None', 'Informational. It is switched in Windows Security, App & browser control. With the updates from March 26, 2026 on, Windows 11 24H2 and 25H2 can turn it on again without a new installation.', N, eval_='Test-PlSmartAppControl', info=True,
    applies={'minBuild': 22621, 'why': 'Smart App Control is part of Windows 11 22H2 and later only; PLAT-APPCONTROL reports App Control for Business, which Windows 10 has.'},
    basis='VERIFIED: Smart App Control is available on Windows 11 22H2 and later; INFERENCE: CI\\Policy VerifiedAndReputablePolicyState (0 off, 1 on, 2 evaluation)',
    refs=['https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview', 'https://support.microsoft.com/help/5079391'])
# Sources of PLAT-BCD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - testsigning, nointegritychecks, bootstatuspolicy values. defaults off; nointegritychecks cannot be set with Secure Boot
#   on. [https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set]
chk('PLAT-BCD', 'PLAT', 'Boot configuration not weakened (signing, debug, recovery)', 'Critical', ['T1553.006', 'T1014', 'T1542', 'T1490'],
    'testsigning, nointegritychecks or debug in the boot configuration let unsigned kernel code (rootkits) load. recoveryenabled No and bootstatuspolicy IgnoreAllFailures are the bcdedit steps ransomware uses to stop Windows from repairing itself.',
    'testsigning/nointegritychecks/debug not set; recovery enabled; boot status policy not IgnoreAllFailures', 'Not set / recovery enabled', 'None',
    'Read-only. Fix with bcdedit /set {current} testsigning off (or nointegritychecks off), bcdedit /set {current} recoveryenabled yes, bcdedit /set {current} bootstatuspolicy displayallfailures.', N,
    eval_='Test-PlBcd', admin=True, basis='VERIFIED: ATT&CK T1490 lists bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures; INFERENCE: element names are not localized, Yes/No values are' '. VERIFIED (1.35.0): testsigning, nointegritychecks, bootstatuspolicy values: defaults off; nointegritychecks cannot be set with Secure Boot on',
    refs=[R_T1490, 'https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set'])
# Sources of PLAT-MITIGATIONS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NOTSET = default applies; names. as claimed.
#   [https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection]
chk('PLAT-MITIGATIONS', 'PLAT', 'System-wide exploit mitigations not disabled', 'High', ['T1211', 'T1068'],
    'DEP, ASLR, SEHOP, CFG and heap validation turned off system-wide make memory-corruption exploits reliable again.',
    'No system mitigation set to OFF', 'NOTSET/ON', 'None', 'Read-only. Reset in Windows Security > App & browser control > Exploit protection.', N,
    eval_='Test-PlSystemMitigations', applies={'minBuild': 16299},
    basis='VERIFIED: Customize exploit protection (system-level mitigations and their PowerShell names; NOTSET means the default applies); INFERENCE: Get-ProcessMitigation -System needs exploit protection (Windows 10 1709 and later)', refs=[R_EXPLOITCUST, R_EXPLOIT])
# Sources of PLAT-SEHOP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Default On (absent = 0). SEHOP is on by default for 64-bit applications.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/overview-of-threat-mitigations-in-windows-10]
# - was wrong in 1.34.0: Default On (absent = 0). disabled or not configured: SEHOP is not enforced for 32-bit processes
#   (pointer, not the Microsoft file). [Microsoft security baseline text (SecGuide), read only in the Tenable transcriptions,
#   e.g. https://www.tenable.com/audits/items/MSCT_Windows_11_25H2_v1.0.0.audit:03f706301e633f217b0a4e5cd81a8fad]
# - Value name. holds DisableExceptionChainValidation. [C:\Windows\System32\ntoskrnl.exe]
# PLAT-SEHOP, finding of 1.35.0 (R-465): "On" is the default for 64-bit programs only (Microsoft Learn, "Override process
# mitigation options"); 32-bit programs, the ones this attack is about, are not covered while nothing is set. Get-ProcessMitigation
# -System on 26H2 says NOTSET. Exploit protection shows "Use default (On)", which hides that. Microsoft sets the value in
# every baseline up to 26H2. Decision: not set is not met, as it is for the baselines.
chk('PLAT-SEHOP', 'PLAT', 'SEHOP enabled', 'Low', ['T1211'],
    'Structured Exception Handler Overwrite Protection breaks a classic exploitation technique.',
    'DisableExceptionChainValidation = 0', 'Not set: on for 64-bit programs only', 'Low', 'Very old 32-bit programs that change the exception chain themselves can stop working. Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', 0, eff=None, absentStatus='Fail')], reboot=True,
    basis='VERIFIED: Microsoft security baselines (Enable Structured Exception Handling Overwrite Protection, up to 26H2) and Override process mitigation options (on by default for 64-bit programs); INFERENCE: which programs break', refs=[R_MSBINTUNE])
# Sources of PLAT-APPCONTROL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Editions. since KB5024351 AppLocker rules are enforced on every edition (Windows 10 2004+, Windows 11).
#   [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker]
chk('PLAT-APPCONTROL', 'PLAT', 'Application control (App Control for Business / AppLocker)', 'Info', ['T1204.002', 'T1218'],
    'Allowlisting is the strongest control against unknown executables, and the top Essential Eight strategy.',
    'An enforced App Control or AppLocker policy', 'None', 'None', 'Informational; design policies carefully before enforcing.', N,
    eval_='Test-PlAppControl', info=True, basis='INFERENCE: CiTool policy listing and AppLocker effective policy' '. VERIFIED (1.35.0): since KB5024351 AppLocker rules are enforced on every edition (Windows 10 2004+, Windows 11)', refs=[R_ACSC, 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker'])

# =========================================================== DATA
# Sources of DATA-BITLOCKER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - XTS-AES, device encryption on many new devices. XTS-AES 128 default; device encryption on all editions; from 24H2 without
#   the DMA and HSTI conditions.
#   [https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/]
chk('DATA-BITLOCKER', 'DATA', 'OS drive encrypted with BitLocker / Device Encryption', 'High', ['T1005', 'T1003'],
    'An unencrypted disk gives anyone with physical access (lost or stolen laptop) all data, cached credentials and the offline SAM.',
    'Protection on, XTS-AES', 'Device encryption on for many new Windows 11 devices', 'None',
    'Read-only. Enable from Control Panel > BitLocker Drive Encryption and escrow the recovery key first.', N,
    eval_='Test-PlBitLocker', admin=True, basis='INFERENCE: Win32_EncryptableVolume ProtectionStatus/EncryptionMethod')
# Sources of DATA-DEVENC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - PreventDeviceEncryption 1 stops it, absent = allowed. REG_DWORD 1 under Control\BitLocker prevents automatic device
#   encryption. [https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/]
# - Read by. the name is there. [C:\Windows\System32\fveapi.dll (string search of the file, 26300.10251)]
chk('DATA-DEVENC', 'DATA', 'Automatic device encryption not switched off', 'Low', ['T1005'],
    'PreventDeviceEncryption = 1 stops Windows from encrypting the drive of a device that qualifies for device encryption, which since Windows 11 24H2 includes more devices. Scripts that strip Windows down often set it; a lost or stolen device is then readable unless BitLocker is turned on some other way.',
    'PreventDeviceEncryption not set to 1', 'Not set: Windows encrypts devices that qualify', 'None',
    'Read-only. Delete the value to let Windows encrypt the drive of a device that qualifies; where BitLocker is managed another way (DATA-BITLOCKER passes), the value does not matter.', N,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\BitLocker', 'PreventDeviceEncryption', 0, eff=0, cmp='in', ok=[0], readonly=True)],
    basis='VERIFIED: BitLocker overview, "Disable device encryption" (PreventDeviceEncryption REG_DWORD 1; keep device encryption on for any systems that support it; 24H2 removed the DMA and HSTI/Modern Standby prerequisites). The page names no other value and no first build.',
    refs=[R_BITLOCKER])
# Sources of DATA-RECALL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowRecallEnablement 0, DisableAIDataAnalysis 1. 0 removes the component, 1 stops snapshots; both delete saved snapshots.
#   [C:\Windows\PolicyDefinitions\WindowsCopilot.admx/.adml]
# - was wrong in 1.34.0: No restart (reboot false). the device has to restart for the removal.
#   [https://learn.microsoft.com/en-us/windows/client-management/manage-recall]
# - only partly so in 1.34.0: Applies from 26100. both policies from 26100.3915 (KB5055627).
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai]
# - only partly so in 1.34.0: Default: available, opt-in. true for PCs that are not managed; on managed PCs Recall is off and
#   removed by default. [https://learn.microsoft.com/en-us/windows/client-management/manage-recall]
# DATA-RECALL, finding of 1.35.0 (R-461): both policies exist from 26100.3915 (KB5055627; Policy CSP WindowsAI). Removing
# Recall needs a restart and deletes the snapshots saved so far (Manage Recall), which no undo of Palisade brings back; the
# check said neither.
chk('DATA-RECALL', 'DATA', 'Recall snapshots disabled (Copilot+ PCs)', 'Medium', ['T1113', 'T1005'],
    'Recall stores periodic screen snapshots and a searchable index. A compromised session or an attacker with the user\'s access can mine it for secrets.',
    'AllowRecallEnablement = 0; DisableAIDataAnalysis = 1', 'Available on Copilot+ PCs, off until the user opts in; removed by default on managed PCs', 'Medium',
    'Removes the Recall component and deletes the snapshots saved so far, which undoing the change does not bring back; enabling it again needs the policy reversed and the feature re-added.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'AllowRecallEnablement', 0, eff=None, absentStatus='Info'),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'DisableAIDataAnalysis', 1, eff=0)], reboot=True,
    applies={'minBuild': 26100, 'minUbr': 3915, 'requiresFn': 'Test-PlRecallInstalled', 'requiresAbsent': 'Pass', 'requiresText': NO_RECALL},
    basis='VERIFIED: Policy CSP WindowsAI and Manage Recall (Recall is the optional feature "Recall", on Copilot+ PCs only); 1.24.0: a PC without it passes, as Recall is the risk (docs/REVIEW.md)', refs=[R_WINAI, R_RECALL])

# =========================================================== SVC
# Sources of SVC-DEFENDER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Automatic; protected. Automatic, do not disable; protection level "antimalware light".
#   [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services ; sc.exe qprotection WinDefend]
chk('SVC-DEFENDER', 'SVC', 'Microsoft Defender Antivirus service running', 'Critical', ['T1685'],
    'Stopping or disabling WinDefend removes antivirus protection entirely.',
    'WinDefend Automatic and Running', 'Automatic, Running', 'None', 'Protected service: Palisade reports it but cannot change it.', N,
    targets=[svc('WinDefend', 'Automatic', 'Running', okStart=['Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=False, readonly=True)],
    applies=DEFENDER, basis='INFERENCE: Defender service names' '. VERIFIED (1.35.0): Automatic; protected: Automatic, do not disable; protection level "antimalware light"',
    refs=['https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services'])
# Sources of SVC-FIREWALL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: mpssvc and BFE Automatic. BFE Automatic; the page lists mpssvc as Manual, the test PC (26300)
#   has it Automatic. [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services ; the test PC]
# - was wrong in 1.34.0: Protected services. protection level NONE for both; administrators merely lack the rights to stop or
#   change them in the service ACL. [sc.exe qprotection and sdshow on the test PC]
# SVC-FIREWALL, 1.35.0 (R-528): neither is a protected service (sc.exe qprotection: NONE); their rights just do not
# let administrators stop or change them (sc.exe sdshow, Windows 11 26H2). Microsoft does not support stopping the
# firewall service: the Start menu, Store apps and activation can fail (Windows Firewall overview).
chk('SVC-FIREWALL', 'SVC', 'Windows Defender Firewall and BFE services running', 'Critical', ['T1686.003'],
    'The firewall (mpssvc) and Base Filtering Engine (BFE) must run for any filtering, including IPsec and WFP-based EDR network isolation.',
    'mpssvc and BFE Automatic and Running', 'Automatic, Running', 'None', 'Read-only: Windows does not let administrators stop or change these services. To turn the firewall off for a test, turn off its profiles.', N,
    targets=[svc('mpssvc', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True),
             svc('BFE', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True)],
    basis='INFERENCE: service names')
# Sources of SVC-EVENTLOG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Automatic, Running. Automatic, do not disable.
#   [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services]
# - was wrong in 1.34.0: Protected service. protection level NONE; the ACL gives administrators full control, including stop
#   and change. [sc.exe qprotection EventLog and sdshow on the test PC]
# SVC-EVENTLOG, 1.35.0 (R-528): "Protected service" was wrong: sc.exe qprotection says NONE, and its rights let an
# administrator stop and disable it, malware that runs as one included. That makes the check matter more. Reported
# only is the choice of Palisade: Windows starts it again by itself, and a service that somebody disabled is a trace
# to look at first.
chk('SVC-EVENTLOG', 'SVC', 'Windows Event Log service running', 'Critical', ['T1685.001', 'T1685.005'],
    'Stopping EventLog (or suspending its threads) blinds every log-based detection.',
    'EventLog Automatic and Running', 'Automatic, Running', 'None', 'Read-only. An administrator, or malware running as one, can stop and disable this service. If it is off, find out who did it before you set it back to Automatic.', N,
    targets=[svc('EventLog', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True)],
    basis='INFERENCE: service name' '. VERIFIED (1.35.0): Automatic, Running: Automatic, do not disable',
    refs=['https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services'])
# Sources of SVC-WSC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - wscsvc and SecurityHealthService are needed. do not disable; both have the level "Windows light".
#   [https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility ; sc.exe qprotection]
# - only partly so in 1.34.0: Start types. the page says wscsvc Manual and SecurityHealthService Automatic; the test PC has
#   Automatic (delayed) and Manual. The check accepts Manual only for the second.
#   [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services]
chk('SVC-WSC', 'SVC', 'Security Center and Security Health services running', 'High', ['T1685'],
    'Security Center aggregates AV/firewall health; stopping it hides security warnings from the user.',
    'wscsvc and SecurityHealthService running', 'Running', 'None', 'Reported only.', N,
    targets=[svc('wscsvc', 'AutomaticDelayed', 'Running', okStart=['Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=False, readonly=True),
             svc('SecurityHealthService', 'Manual', 'Running', okStart=['Manual', 'Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=True, readonly=True)],
    basis='INFERENCE: service names' '. VERIFIED (1.35.0): wscsvc and SecurityHealthService are needed: do not disable; both have the level "Windows light"',
    refs=['https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility'])
# Sources of SVC-WU, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Manual (trigger start). Manual; started by policy triggers.
#   [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services ; sc.exe qtriggerinfo on the test PC]
# - Disabling stops patching. updates and programs that use the update agent stop.
#   [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services]
# SVC-WU, finding of 1.35.0 (R-478): wuauserv alone does not say whether updates arrive. Update Orchestrator (UsoSvc) scans,
# downloads and installs, and Windows Update Medic (WaaSMedicSvc) repairs the parts; Microsoft lists both as "do not
# disable" (Services to optimize, IoT Enterprise), and the tools that stop updates disable all three. Start types as read on
# 26H2: UsoSvc automatic (delayed), WaaSMedicSvc manual.
chk('SVC-WU', 'SVC', 'Windows Update service not disabled', 'High', ['T1685'],
    'Disabling wuauserv is a common "tuning" and malware tactic that silently stops patching.',
    'wuauserv, UsoSvc and WaaSMedicSvc not Disabled', 'Manual (trigger start); UsoSvc starts with Windows', 'Low', 'Restores the ability to install updates.', E,
    targets=[svc('wuauserv', 'Manual', None, okStart=['Manual', 'Automatic', 'AutomaticDelayed'], defStart='Manual', absentOk=False),
             svc('UsoSvc', 'AutomaticDelayed', None, okStart=['Manual', 'Automatic', 'AutomaticDelayed'], defStart='AutomaticDelayed'),
             svc('WaaSMedicSvc', 'Manual', None, okStart=['Manual', 'Automatic', 'AutomaticDelayed'], defStart='Manual')],
    basis='VERIFIED: Services to optimize (UsoSvc and WaaSMedicSvc: do not disable; stopping UsoSvc prevents download and install)', refs=[R_IOTSVC])
# Sources of SVC-SENSE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - OnboardingState = 1. compliance rule. [https://learn.microsoft.com/en-us/defender-endpoint/configure-endpoints-sccm]
# - Stopped until onboarded. Manual. [https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services ; the
#   test PC (not onboarded: Manual, stopped)]
chk('SVC-SENSE', 'SVC', 'Defender for Endpoint sensor running (if onboarded)', 'High', ['T1685'],
    'If the MDE sensor is installed but not running, the device is dark to the SOC.',
    'Sense Running', 'Present and stopped until the PC is onboarded', 'None', 'Reported only.', N,
    targets=[svc('Sense', 'Automatic', 'Running', okStart=['Automatic', 'AutomaticDelayed', 'Manual'], okStatus=['Running'], absentOk=False, readonly=True)],
    applies={'requiresFn': 'Test-PlMdeOnboarded', 'requiresText': 'This PC is not onboarded to Microsoft Defender for Endpoint, so its sensor (the Sense service) is not meant to run.'},
    basis='INFERENCE: MDE sensor service name; VERIFIED: OnboardingState = 1 under HKLM\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\Status is the compliance rule Microsoft gives for an onboarded device; INFERENCE: the OnboardingInfo policy, which onboards it, counts as set up to be',
    refs=['https://learn.microsoft.com/en-us/defender-endpoint/configure-endpoints-sccm', 'https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-onboarding'])
HK_GPREG = r'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
# Sources of SVC-GPREAPPLY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Names and values. NoGPOListChanges 0 = process always, NoBackgroundPolicy 0 = background too.
#   [C:\Windows\PolicyDefinitions\GroupPolicy.admx (CSE_Registry)]
# - Default: only when a GPO changed. the option is off by default.
#   [https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/tools]
# - About 90 minutes. 90 minutes plus 0 to 30 at random. [C:\Windows\PolicyDefinitions\en-US\GroupPolicy.adml]
# - was wrong in 1.34.0: Only side effect: a little longer. Microsoft advises to leave this policy not configured (or
#   Disabled) where the firewall is managed by Group Policy: every refresh rewrites the firewall filters, once for each GPO,
#   and an error leaves them incomplete: allowed traffic blocked, local rules instead of domain rules, no IPsec connections.
#   [https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/tools]
# - was wrong in 1.34.0: Only side effect: a little longer. network connections drop after a refresh when the LLTDIO/RSPNDR
#   policies are set.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/network-disconnection-after-configuring-lltdio-rspndr-gpos]
# - only partly so in 1.34.0: Not in the Windows 11 baselines. the Intune baselines for 23H2, 24H2, 25H2 and 26H2 have it on
#   (background yes, process always yes).
#   [https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings?pivots=mdm-26h2]
# SVC-GPREAPPLY, 1.35.0 (R-528): two effects were missing. Where firewall rules come from Group Policy, Microsoft
# advises against this policy: every refresh writes the filters anew, and an error leaves them incomplete (Windows
# Firewall, Microsoft Learn). With the LLTDIO or RSPNDR policies set, connections drop at each refresh
# (network-disconnection-after-configuring, Microsoft Learn). And the setting is in the Intune baselines 23H2 to 26H2,
# though not in the Group Policy baseline. It stays in no profile: read the warning first.
chk('SVC-GPREAPPLY', 'SVC', 'Group Policy reapplies registry policies even when unchanged', 'Low', ['T1112'],
    'By default Windows applies the registry part of Group Policy only when a GPO changes, so a policy value that a local administrator, a tool or malware changes (turning off Defender or the firewall, for example) stays changed until someone edits the GPO. Reprocessing at every background refresh puts the domain values back within about 90 minutes.',
    'NoGPOListChanges = 0 (process even if the Group Policy objects have not changed), NoBackgroundPolicy = 0 (apply during background processing)',
    'Not configured: registry policy is applied in the background, but only when a GPO changed', 'Low',
    'Registry policies are rewritten at every background refresh, which takes a little longer; a local change to a value that Group Policy manages is undone at the next refresh. Do not turn it on where firewall rules come from Group Policy: each refresh writes the filters anew, and an error leaves them incomplete, so that allowed traffic is blocked (Microsoft).', N,
    targets=[reg(HK_GPREG, 'NoGPOListChanges', 0, eff=1), reg(HK_GPREG, 'NoBackgroundPolicy', 0, eff=0)],
    applies=DOMAIN,
    basis='INFERENCE: Windows 10 22H2 security baseline and DISA Windows 10 STIG V-63609 as transcribed by HardeningKitty (Configure registry policy processing, both options 0); on in the Intune security baselines for Windows 11 23H2 to 26H2, not in the Group Policy baseline',
    refs=['https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724',
          'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-grouppolicy'])

# =========================================================== PERS
# =========================================================== Coverage additions (v1.1)
# Sources of UPD-WSUS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - TLS section and the risk. as claimed; metadata over 8531, payloads stay on 8530 and are checked by signature and hash.
#   [https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus]
chk('UPD-WSUS', 'UPD', 'WSUS update source uses HTTPS', 'High', ['T1557', 'T1072'],
    'When a device takes updates from a WSUS server over plain HTTP, anyone on the network path can tamper with update metadata and get malicious software installed on the client.',
    'WUServer and WUStatusServer use https:// (or WSUS is not used)', 'Not configured: updates come from Microsoft Update over HTTPS', 'None',
    'Read-only. Configure TLS on the WSUS server and point the policy at https://<fqdn>:8531.', N,
    eval_='Test-PlWsusTransport',
    basis='VERIFIED: Microsoft Learn, Configure WSUS section 2.3 (use TLS; without it an attacker can install malicious software on clients)', refs=[R_WSUS])
# UPD-STOREAPPS (1.35.0, R-556). Source: WindowsStore.admx (AutoDownload 2 off, 4 on; not configured: the setting in the Store
# decides, whose place no page names, so it is not read). Decision: only the policy value 2 fails.
chk('UPD-STOREAPPS', 'UPD', 'Store apps update by themselves', 'Medium', ['T1203'],
    'Apps from the Microsoft Store, among them parts of Windows such as Photos and Notepad, get security fixes through the Store. With the update off, known holes stay open.',
    'AutoDownload absent or 4', 'Not configured (the setting in the Store, on by default)', 'Low', 'Store apps are updated in the background again. Leave it where Intune or Configuration Manager updates the apps.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\WindowsStore', 'AutoDownload', 4, eff=4)],
    basis='VERIFIED: WindowsStore.admx (DisableAutoInstall) and Policy CSP ApplicationManagement; INFERENCE: on by default in the Store', refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement'])
# Sources of PLAT-SBCERT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - June and October 2026. KEK CA June 24, UEFI CA June 27, Windows Production PCA October 19, 2026.
#   [https://support.microsoft.com/help/5062710]
# - PCs still start but get no more boot fixes. as claimed. [https://support.microsoft.com/help/5079373]
# - Status values. Updated / InProgress / NotStarted; UEFICA2023Error 0 or absent.
#   [https://support.microsoft.com/help/5068202]
# - only partly so in 1.34.0: Media signed only with the old certificate may stop booting later. the page describes the
#   opposite too: new installation media will start with the 2023 loader and fail on firmware without the 2023 certificate.
#   [https://support.microsoft.com/en-us/servicing/os/secure-boot/2026/10/kb5132953-windows-production-ca-2011-expiration-bootloader-updates]
# PLAT-SBCERT, 1.35.0 (R-528): the other way round fails too: media that Microsoft publishes from now on start with
# the loader of 2023, and not on a PC that knows the certificates of 2011 only; old media stop only where the
# certificate of 2011 is revoked. A new boot loader can also ask for the BitLocker recovery key (KB5132953).
chk('PLAT-SBCERT', 'PLAT', 'Secure Boot trusts the 2023 Microsoft certificates', 'High', ['T1542.003'],
    'The 2011 Microsoft Secure Boot CAs expired in June 2026 (KEK CA, UEFI CA) and October 2026 (Windows Production PCA). Devices left on the 2011 chain still boot, but can no longer receive boot manager updates, DB/DBX revocations or fixes for new boot-level vulnerabilities.',
    'UEFICA2023Status = Updated, and UEFICA2023Error absent or 0',
    'Rolled out by Windows Update in phases; some devices need an OEM firmware update first', 'None',
    'Read-only. Install the latest cumulative update and OEM firmware. IT-managed devices can start the update with the AvailableUpdates value described in KB5068202.', N,
    eval_='Test-PlSecureBootCerts', admin=True,
    basis='VERIFIED: KB5062710 and KB5079373 (expiry dates and impact); KB5068202 (Servicing registry values: UEFICA2023Status is Updated once all new keys and the new boot manager are in place; WindowsUEFICA2023Capable is for reference only and not to be used for the status)', refs=[R_SBCERT, R_SBEXPIRE, R_SBKEYS])
# Sources of PLAT-SBOPTOUT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 opts out; default opt in; key. as claimed; the task runs every 12 hours. [https://support.microsoft.com/help/5068202 ;
#   C:\Windows\PolicyDefinitions\SecureBoot.admx]
chk('PLAT-SBOPTOUT', 'PLAT', 'Windows is not kept from updating the Secure Boot certificates', 'Medium', ['T1542.003'],
    'Windows Update replaces the Secure Boot certificates of 2011, which expire from June 2026, with those of 2023. HighConfidenceOptOut = 1 keeps this PC out of that automatic rollout, so it stays on certificates that can no longer sign boot manager fixes and revocations.',
    'HighConfidenceOptOut absent or 0', 'Not set: in the automatic rollout', 'Medium',
    'Windows may then update the Secure Boot variables of the firmware as its rollout reaches this PC. That firmware change cannot be undone from Windows, and Palisade does not make it: it only removes the opt-out.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot', 'HighConfidenceOptOut', 0, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5068202 (HighConfidenceOptOut = 1 opts out of the automatic deployment through updates) and SecureBoot.admx of Windows (key SYSTEM\\CurrentControlSet\\Control\\SecureBoot, enabled 1, disabled 0; the policy is named for the deployment, its value opts out)',
    refs=[R_SBKEYS])
HK_FSCTL = r'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem'
HK_KERNELPOL = r'HKLM\SYSTEM\CurrentControlSet\Policies'
# Sources of PLAT-REFSREMOVABLE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0/1/2, both places, policy wins, restart, audit default, block by default January 2027. as claimed; event 524 in the
#   System log. [https://support.microsoft.com/help/5130741]
# - Builds and KBs of October 13, 2026. 26100/26200/26300.9711, 28000.3231, 22631.7652, 19045/19044.7807, 17763.9376.
#   [https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information ;
#   https://learn.microsoft.com/en-us/windows/release-health/release-information]
# - 14393.9612 (KB5126868). released October 13, 2026; the next update (KB5134123) is for ESU only.
#   [https://learn.microsoft.com/en-us/windows/release-health/release-information]
chk('PLAT-REFSREMOVABLE', 'PLAT', 'ReFS volumes on removable disks are not mounted', 'Low', ['T1091'],
    'Windows reads the file system of a disk in its core as soon as the disk is connected, so a disk with a manipulated file system is a way in. ReFS on a removable disk is no supported configuration, and since the update of October 13, 2026 Windows can refuse to mount it.',
    'RefsRemovableDeviceMountPolicy = 2 (block)', 'Not set: 1, audit only; Microsoft announced blocking as the default for January 2027', 'Low',
    'ReFS volumes on USB disks and other external disks can no longer be opened on this PC; copy their data to a supported disk first. NTFS, exFAT and FAT disks are not affected. A restart is needed.', S, reboot=True,
    targets=[reg(HK_FSCTL, 'RefsRemovableDeviceMountPolicy', 2, eff=None, absentStatus='Info', policy=(HK_KERNELPOL, 'RefsRemovableDeviceMountPolicy')),
             reg(HK_KERNELPOL, 'RefsRemovableDeviceMountPolicy', 2, eff=None, absentStatus='Info', local=(HK_FSCTL, 'RefsRemovableDeviceMountPolicy'))],
    applies={'minUpdate': _REFS_2026_10},
    basis='VERIFIED: KB5130741 (RefsRemovableDeviceMountPolicy, DWORD, 0 off, 1 audit, 2 block; the Group Policy value under HKLM\\SYSTEM\\CurrentControlSet\\Policies wins over the one under Control\\FileSystem; restart needed); the builds from the page of each update of October 13, 2026', refs=[R_REFSMOUNT, R_WIN11REL])
# Sources of PLAT-DMA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0/1/2, default 1, Pro and above, 1809+. as claimed.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-dmaguard ;
#   C:\Windows\PolicyDefinitions\DmaGuard.admx]
chk('PLAT-DMA', 'PLAT', 'Kernel DMA Protection blocks incompatible external devices', 'Medium', ['T1200'],
    'Thunderbolt/USB4 and other external PCIe devices can read and write memory directly (DMA). Kernel DMA Protection isolates devices whose drivers support DMA remapping; the enumeration policy decides what happens to devices whose drivers do not.',
    'DeviceEnumerationPolicy = 0 (block all incompatible devices)', '1: incompatible devices start only after sign-in or unlock', 'Medium',
    'Docks, eGPUs and capture devices whose drivers lack DMA remapping stop working until the vendor ships a compatible driver. Only effective where the firmware supports Kernel DMA Protection.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection', 'DeviceEnumerationPolicy', 0, eff=1, cmp='in', ok=[0])],
    applies={'notFamilies': ['Home'], 'minBuild': 17763}, basis='VERIFIED: Policy CSP DmaGuard DeviceEnumerationPolicy (0 block all, 1 default, 2 allow all; Pro and above, build 17763+)', refs=[R_DMA],
    vmNote='A virtual machine has no Thunderbolt or other external PCIe ports of its own: Kernel DMA Protection matters on the computer that hosts it.')
# Sources of PLAT-SPECEXEC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Bit 0 / bit 1, override 3 and 0 with mask 3. as claimed; override 1 disables Spectre v2 alone, so the bits can be
#   VERIFIED. [https://support.microsoft.com/help/4073119]
# - only partly so in 1.34.0: Absent: mitigations on for client Windows. not all: user-to-kernel protection for CVE-2017-5715
#   on AMD and ARM, Speculative Store Bypass, and Intel Branch History Injection are off by default.
#   [https://support.microsoft.com/help/4073119]
# PLAT-SPECEXEC, 1.35.0 (R-528): the advice was to delete both values, which also takes away protections an
# administrator turned on (8, 64, 72, 8264, 0x800000 and their sums). Clearing bits 0 and 1 keeps them. And "on by
# default" is not true of all: protection of AMD and ARM processors from CVE-2017-5715 between user and kernel,
# Speculative Store Bypass and Intel Branch History Injection need a value (KB4073119).
chk('PLAT-SPECEXEC', 'PLAT', 'Spectre/Meltdown kernel mitigations not disabled', 'High', ['T1212', 'T1068'],
    'FeatureSettingsOverride with bit 0 or 1 set turns off the Windows mitigations for CVE-2017-5715 (Spectre variant 2) and CVE-2017-5754 (Meltdown), so unprivileged code can read kernel or other-process memory on affected CPUs. It is usually set to win back performance.',
    'FeatureSettingsOverride bits 0 and 1 clear (or the values absent)', 'Absent: the default mitigations; some more need a value (KB4073119)', 'None',
    'Read-only. Clear bits 0 and 1 of FeatureSettingsOverride (subtract 1, 2 or 3), keep its other bits, which turn protections on, and restart. Where the value is 1, 2 or 3, delete it and FeatureSettingsOverrideMask.', N,
    eval_='Test-PlSpecExec',
    basis='VERIFIED: KB4073119 (override 3 + mask 3 disables both mitigations, 0 + mask 3 enables); INFERENCE: bit 0 = CVE-2017-5715, bit 1 = CVE-2017-5754', refs=[R_SPEC])
# Sources of EXEC-CERTPAD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Any non-zero value enables the check; absent = off. Same.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2013-3900]
# - only partly so in 1.34.0: Revision 2.3 corrected the type to REG_DWORD. Revision 2.3 (Nov 12, 2024) says REG_DWORD;
#   revision 2.4 (Dec 23, 2024) says the type does not matter as long as the data is 1 to 4 bytes and non-zero.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2013-3900]
# - was wrong in 1.34.0: Restart recommended. The advisory requires a restart.
#   [https://learn.microsoft.com/en-us/security-updates/securityadvisories/2014/2915720]
# EXEC-CERTPAD, finding of 1.35.0 (R-463): revision 2.4 of the CVE (December 23, 2024) says the type does not matter as long
# as the data is 1 to 4 bytes and not zero, so the "1" as text that many guides write works. Palisade warned that Windows
# may not read it (anyType stops that). And advisory 2915720 asks for a restart, the check only recommended one.
chk('EXEC-CERTPAD', 'EXEC', 'Strict Authenticode padding check on (CVE-2013-3900)', 'Medium', ['T1553.002', 'T1027'],
    'Without the stricter check, data appended to the signature area of a signed PE file does not invalidate the signature, so a signed binary can carry an extra payload and still show as validly signed. CISA lists CVE-2013-3900 as known exploited.',
    'EnableCertPaddingCheck = 1 (DWORD) under Wintrust\\Config, native and WOW6432Node', 'Not set: the stricter check is dormant', 'Low',
    'Installers that append data after their signature show as unsigned and may be blocked. A restart is needed.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, eff=0, cmp='ge', anyType=True),
             reg(r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, eff=0, cmp='ge', anyType=True)], reboot=True,
    basis='VERIFIED: MSRC CVE-2013-3900 (any value that is not zero enables; revision 2.3 names REG_DWORD, revision 2.4 any type of 1 to 4 bytes); Security Advisory 2915720 (restart); CISA KEV (added 2022-01-10)', refs=[R_PADDING, R_KEV])
# Sources of CRED-ARSO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DisableAutomaticRestartSignOn = 1 turns it off; credentials kept as an LSA secret; on by default on clients. stated there.
#   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/winlogon-automatic-restart-sign-on--arso-]
# - only partly so in 1.34.0: only after update restarts. on PCs not joined to a domain or Entra ID it also covers restarts
#   and shutdowns the user starts. [C:\Windows\PolicyDefinitions\en-US\WinLogon.adml]
# CRED-ARSO, 1.35.0 (R-528): the texts spoke of update restarts only. On a PC that is in no domain it also signs in
# after a restart or shutdown that the user starts (WinLogon.adml of Windows 11 26H2). By default it does so only
# while BitLocker is on and not suspended (ConfigAutomaticRestartSignOn).
chk('CRED-ARSO', 'CRED', 'No automatic sign-in after restarts (ARSO)', 'Low', ['T1003.004'],
    'Automatic Restart Sign-On saves the last user\'s credentials as an LSA secret so Windows can sign them in and lock the session after an update restart, and on a PC in no domain after any restart or shutdown the user starts. Disabling it keeps those credentials off the device.',
    'DisableAutomaticRestartSignOn = 1', 'Not configured: ARSO on for client editions', 'Low',
    'After a restart the user signs in manually; lock-screen apps start only after sign-in.', E,
    targets=[reg(HK_POL_SYS, 'DisableAutomaticRestartSignOn', 1, eff=0)],
    basis='VERIFIED: Winlogon ARSO documentation (1 disables; credentials stored as an LSA secret); DISA STIG requires 1', refs=[R_ARSO])
# Sources of CRED-HIVEACL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - fix by icacls, then delete shadow copies. same commands.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2021-36934 ; https://support.microsoft.com/help/5005357]
# - was wrong in 1.34.0: the update alone does not fix existing ACLs. the update corrects the ACLs of the system files at
#   risk, SAM included; only shadow copies stay. [https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2021-36934
#   (FAQ)]
# - CISA known exploited since 2022-02-10. same date.
#   [https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json]
# - default SYSTEM and Administrators. no one else. [ACL of the three files on the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1003/002/ ; https://attack.mitre.org/techniques/T1068/]
# CRED-HIVEACL, 1.35.0 (R-528): the update does repair the rights of the files; only the shadow copies made before it
# keep the old ones (FAQ of CVE-2021-36934, MSRC). Restoring an old backup can bring the weak rights back.
chk('CRED-HIVEACL', 'CRED', 'SAM, SYSTEM and SECURITY hives not readable by users (HiveNightmare)', 'Critical', ['T1003.002', 'T1068'],
    'CVE-2021-36934 left the registry hive files readable by BUILTIN\\Users, so any user could copy SAM/SYSTEM/SECURITY from a shadow copy and extract local password hashes and LSA secrets. The update corrects the rights of the files; shadow copies made before it keep the old ones, and an old backup can bring them back. CISA lists it as known exploited.',
    'No read access for Users, Authenticated Users or Everyone on %windir%\\System32\\config\\SAM, SYSTEM and SECURITY', 'Administrators and SYSTEM only', 'None',
    'Read-only. Fix: icacls %windir%\\system32\\config\\*.* /inheritance:e, then delete shadow copies made before the fix (KB5005357) and create a new restore point.', N,
    eval_='Test-PlHiveAcl', admin=True,
    basis='VERIFIED: MSRC CVE-2021-36934 workaround and FAQ; KB5005357; CISA KEV (added 2022-02-10)', refs=[R_HIVE, R_HIVEKB, R_KEV])
# Sources of LOG-MININT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Key path is read by Windows. The event log service holds this exact path; lsasrv.dll logs that it assumes WinPE when the
#   key opens. [C:\Windows\System32\wevtsvc.dll and lsasrv.dll (strings)]
# - no source found: The Event Log service stops writing events after a restart. No Microsoft page found. MITRE only says that
#   adding the key disables Event Viewer, under a mitigation; third-party detection rules say that events stop.
#   [https://attack.mitre.org/techniques/T1685/001/ (pointer only)]
# - Absent on a normal installation. Absent here; no Microsoft statement found. [Test-Path on the test PC]
# LOG-MININT, 1.35.0 (R-528): no page of Microsoft says that the Event Log service stops writing. MITRE and CAR are
# other parties, so this is an inference, with MiniNt named in wevtsvc.dll of Windows 11 26H2 as local evidence.
chk('LOG-MININT', 'LOG', 'MiniNt key absent (event logging not suppressed)', 'Critical', ['T1685.001'],
    'Creating HKLM\\SYSTEM\\CurrentControlSet\\Control\\MiniNt makes Windows treat itself as WinPE after the next restart, and the Event Log service stops writing events. A normal installation never has this key.',
    'Key absent', 'Absent', 'None', 'Read-only. Delete the key, restart, and find out who created it (registry auditing, Sysmon event 12).', N,
    eval_='Test-PlMiniNt',
    basis='INFERENCE: MITRE ATT&CK T1685.001 and CAR-2022-03-001 (MiniNt key creation disables event logging after a reboot); wevtsvc.dll of Windows 11 26H2 names the key', refs=[R_CARMININT])
# Sources of LOG-AUTOLOGGER, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Start 1 = session starts at next restart, 0 = not. As stated.
#   [https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session]
# - Factory value 1. Start=1 for EventLog-Security, DefenderApiLogger, DefenderAuditLogger. For EventLog-Application and
#   EventLog-System only the value on the test PC (1) was read. [Decoded manifests
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-eventlog_10.0.26100.* and amd64_windows-defender-service_10.0.26100.*]
# - Start=0 silences the logs (MITRE T1685.001). Describes exactly this for Security, System and Application.
#   [https://attack.mitre.org/techniques/T1685/001/ (pointer)]
chk('LOG-AUTOLOGGER', 'LOG', 'Event Log and Defender autologger sessions enabled', 'High', ['T1685.001'],
    'Setting Start = 0 on the EventLog-* autologger sessions stops those logs from being written after the next restart, without touching the Event Log service or the audit policy. The same value on DefenderApiLogger and DefenderAuditLogger silences the trace sessions that record Defender activity.',
    'Start = 1 for EventLog-Application, EventLog-System, EventLog-Security, DefenderApiLogger and DefenderAuditLogger', '1', 'None', 'Restart required for a change to take effect.', E,
    targets=[reg('HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-' + n, 'Start', 1, def_=1, eff=None, absentStatus='Warn')
             for n in ('Application', 'System', 'Security')] +
            [reg('HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\' + n, 'Start', 1, def_=1, eff=None, absentStatus='Info')
             for n in ('DefenderApiLogger', 'DefenderAuditLogger')],
    reboot=True, admin=True,
    basis='VERIFIED: MITRE ATT&CK T1685.001 (autologger Start value); INFERENCE: default value 1 (read on Windows 10 22H2 and Windows 11 24H2); the Defender sessions after the SigmaHQ rule on disabled autologger sessions, a missing Defender session reads as Info' '. VERIFIED (1.35.0): Start 1 = session starts at next restart, 0 = not: As stated',
    refs=['https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session'])
# Sources of NET-SPOOLRPC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default 1 from September 14, 2021. enforced from that update; clients need the January 12, 2021 update; restart the
#   spooler or the device. [https://support.microsoft.com/help/4599464]
# - Build list. 14393.4651, 17763.2183, 18363.1801, 19041-19043.1237.
#   [https://learn.microsoft.com/en-us/windows/release-health/release-information]
chk('NET-SPOOLRPC', 'NET', 'Print Spooler RPC packet privacy enforced (CVE-2021-1678)', 'Medium', ['T1557'],
    'RpcAuthnLevelPrivacyEnabled = 0 lowers the authentication level of the IRemoteWinspool RPC interface and reopens the relay path fixed for CVE-2021-1678.',
    'RpcAuthnLevelPrivacyEnabled absent or 1', 'Enforced (1) since the September 14, 2021 updates', 'Low',
    'Only print clients without the January 2021 update fail to print. Restart the spooler or the device.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', 1, eff=0, effRules=[{'minUpdate': _B2021_09, 'eff': 1}])],
    basis='VERIFIED: KB4599464 (REG_DWORD; 1 enforces, 0 not recommended; default 1 from the 2021-09-14 updates); the builds from the page of each of those updates', refs=[R_SPOOLRPC, R_PRINTCSP])
# Sources of EXEC-SAFEDLL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - On by default, 0 switches it off. Same.
#   [https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order]
# - no source found: A restart is needed. Not stated on the page.
chk('EXEC-SAFEDLL', 'EXEC', 'Safe DLL search mode not disabled', 'Medium', ['T1574.001'],
    'SafeDllSearchMode = 0 makes Windows search the current folder before the system folders when loading DLLs, so a DLL planted next to a document or in a working folder is loaded instead of the system copy.',
    'SafeDllSearchMode absent or 1', 'Absent (enabled)', 'None', 'No expected breakage. Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager', 'SafeDllSearchMode', 1, eff=1)], reboot=True,
    basis='VERIFIED: Dynamic-link library search order (enabled by default; 0 disables)', refs=[R_DLLORDER])
# Sources of PRIV-SUDO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value Enabled, 0 to 3, default 3, 24H2. Same; the INFERENCE can become VERIFIED with the ADMX of Windows itself.
#   [C:\Windows\PolicyDefinitions\Sudo.admx; https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-sudo]
chk('PRIV-SUDO', 'PRIV', 'Sudo for Windows disabled or limited to a new window', 'Medium', ['T1548.002'],
    'In inline mode an unelevated process in the same console can send input to, and read output from, the elevated process. Microsoft documents sudo as a potential elevation-of-privilege vector in that configuration.',
    'Policy Enabled = 0 (disabled) or 1 (force new window)', 'Not configured: users can turn sudo on in Settings, including inline mode', 'Low',
    'sudo.exe stops working (0) or always opens a new elevated window (1).', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Sudo', 'Enabled', 0, eff=None, cmp='in', ok=[0, 1], absentStatus='Info')],
    applies={'minBuild': 26100},
    basis='VERIFIED: Sudo for Windows (inline-mode risk); Policy CSP Sudo EnableSudo (0 to 3, default 3, key Software\\Policies\\Microsoft\\Windows\\Sudo); INFERENCE: value name Enabled from a Sudo.admx mirror',
    refs=[R_SUDO, R_SUDOCSP])

# ================================================================ 1.3 additions (gap research, 2026-12)
# Settings found missing when the catalog was compared with CIS Windows 11 and current Microsoft guidance.
# Each one is checked against the Microsoft page in its refs; see docs/COVERAGE.md for what was left out and why.
# EXEC-MSIXUNSIGNED (1.35.0, R-554). Source: AppxPackageManager.admx (Windows 10 22H2 and later: with the policy, AllowUnsigned is
# false unless an installation asks for it) and Create an unsigned MSIX package (Microsoft Learn). Decision: strict profile, as
# unsigned packages already need PowerShell and a marked publisher name. BlockNonAdminUserInstall is left out: it stops
# every app installation of a standard user outside the Store, which is a decision about users, not a protection.
chk('EXEC-MSIXUNSIGNED', 'EXEC', 'Unsigned app packages are refused unless asked for', 'Low', ['T1553.002', 'T1204.002'],
    'Windows 11 can install app packages without a signature for one user, so nothing says who made them.',
    'DisablePerUserUnsignedPackagesByDefault = 1', 'Off', 'Low', 'Developers who install their own unsigned packages have to ask for it in every installation.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx', 'DisablePerUserUnsignedPackagesByDefault', 1, eff=0)], applies={'minBuild': 22621},
    basis='VERIFIED: AppxPackageManager.admx and .adml of Windows 11 26H2; Create an unsigned MSIX package (Microsoft Learn)', refs=['https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package'])
HK_APPINST = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
HK_SYSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'
NETFX = [r'HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319',
         r'HKLM\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727']
# Sources of EXEC-WINGET, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableMSAppInstallerProtocol 0; link installs off from 1.21.3421.0. Same.
#   [https://www.microsoft.com/en-us/msrc/blog/2023/12/microsoft-addresses-app-installer-abuse;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller]
# - Hash override and local manifests allowed when not configured. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller]
# - no source found: winget admin settings keep the archive scan override off by default. Lists the admin settings, not their
#   defaults. [https://learn.microsoft.com/en-us/windows/package-manager/winget/settings]
# EXEC-WINGET, 1.35.0 (R-528): EnableLocalManifestFiles = 0 stops "winget install --manifest" altogether, which the
# effect left out. The archive scan override is for installs from such a manifest only (DesktopAppInstaller.admx), so
# it has nothing left to do then; it is set for the case that manifests are allowed again.
chk('EXEC-WINGET', 'EXEC', 'App Installer link installs and winget safety overrides blocked', 'Medium', ['T1204.002', 'T1566.002', 'T1105'],
    'The ms-appinstaller link handler lets a web page start an MSIX install directly; several ransomware-linked groups used it in late 2023 to get past SmartScreen and download warnings. The winget overrides let a user skip installer hash validation and the malware scan of archives.',
    'EnableMSAppInstallerProtocol = 0, EnableHashOverride = 0, EnableLocalArchiveMalwareScanOverride = 0, EnableLocalManifestFiles = 0, EnableBypassCertificatePinningForMicrosoftStore = 0',
    'Link installs blocked by App Installer 1.21.3421.0 and later; users may turn on the hash override and install from local manifests; archive scan override follows winget admin settings',
    'Low', 'Websites can no longer open App Installer directly; download the .msix or .appinstaller file and open it instead.', E,
    targets=[reg(HK_APPINST, 'EnableMSAppInstallerProtocol', 0, eff=0), reg(HK_APPINST, 'EnableHashOverride', 0, eff=1),
             reg(HK_APPINST, 'EnableLocalArchiveMalwareScanOverride', 0, eff=0), reg(HK_APPINST, 'EnableLocalManifestFiles', 0, eff=1),
             # 1.35.0 (R-558), DesktopAppInstaller.admx: 1 lets winget talk to a Store source whose certificate is not the Store's.
             reg(HK_APPINST, 'EnableBypassCertificatePinningForMicrosoftStore', 0, eff=0)],
    toggle='App Installer link installs and winget overrides blocked', applies={'minBuild': 17763},
    basis='VERIFIED: Policy CSP DesktopAppInstaller (not configured: link installs blocked, hash override and local manifests allowed; local manifests from Windows 11 22H2) and MSRC App Installer advisory; INFERENCE: winget admin settings keep the archive scan override off when the policy is not configured',
    refs=[R_APPINST, R_APPINSTABUSE])
# Sources of LOG-PS7SBL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - PowerShellCore policy key, PowerShellCore/Operational, 4104, RegisterManifest.ps1. As stated.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows]
# - Absent: suspicious blocks are logged. Blocks with suspicious content are logged by force, except when the setting is
#   explicitly false (0).
#   [https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/engine/runtime/CompiledScriptBlock.cs]
chk('LOG-PS7SBL', 'LOG', 'PowerShell 7 script block logging on', 'High', ['T1059.001', 'T1027'],
    'PowerShell 7 (pwsh.exe) has its own policy key, so turning on script block logging for Windows PowerShell does not cover it. An attacker who finds pwsh.exe installed can run code that LOG-SBL never records.',
    'PowerShellCore EnableScriptBlockLogging = 1', 'Off (only suspicious blocks are auto-logged)', 'Low',
    'Increases PowerShellCore/Operational log volume; run RegisterManifest.ps1 from the PowerShell 7 folder if that log is missing.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, eff=0)],
    toggle='PowerShell 7 script block logging on', applies={'requiresFn': 'Test-PlPwsh7Installed', 'requiresText': 'PowerShell 7 (pwsh.exe) is not installed on this PC.'},
    basis='VERIFIED: about_Logging_Windows (PowerShellCore policy key, PowerShellCore/Operational log, event provider registration)', refs=[R_PSLOG])
# Sources of LOG-TASKSCHED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off by default on clients. Enabled=0, MaxSize 10,485,760. [Channel registration under
#   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels on the test PC and the decoded Task Scheduler manifest]
# - wevtutil /e. Switches a log on or off.
#   [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil]
chk('LOG-TASKSCHED', 'LOG', 'Task Scheduler history (operational log) on', 'Medium', ['T1053.005'],
    'Scheduled tasks are a top persistence and lateral-movement tool. With the Task Scheduler operational log off there is no record of which task ran, when, or what it started.',
    'Microsoft-Windows-TaskScheduler/Operational enabled', 'Off on client Windows (Task Scheduler shows "Enable All Tasks History")', 'Low',
    'Adds a small, busy log (default 10 MB, overwritten as it fills).', E,
    targets=[evle('Microsoft-Windows-TaskScheduler/Operational')], toggle='Task Scheduler history on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: the log is disabled by default on client editions',
    refs=[R_WEVTUTIL])
# Sources of LOG-CHANNELS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - wevtutil can switch a log off. As stated.
#   [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil]
# - PowerShell/Operational and WMI-Activity/Operational record by default. Enabled by default. [Decoded manifests and channel
#   registrations on the test PC]
# - no source found: Which logs record attack activity. A choice of the project;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection
#   names a similar set.
chk('LOG-CHANNELS', 'LOG', 'Event logs that record attack activity are not switched off', 'Medium', ['T1685.001'],
    'Switching off a log such as PowerShell/Operational, WMI-Activity or the Remote Desktop logs with one wevtutil command removes the record of what an attacker does next, without stopping the Event Log service or touching the audit policy.',
    'No findings', 'n/a', 'None',
    'Read-only. Every event log is listed on the Running & Persistence tab (kind EventLog), where each can be switched on or off with journaling.', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: which logs record attack activity, and that Windows 10 and 11 write them by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL, 'https://attack.mitre.org/techniques/T1685/001/'])
# Sources of LOG-CLEARED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1102 in Security. Audit log was cleared, with the account.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102]
# - 104 in System. 104 = log file was cleared, channel System; Microsoft's event forwarding guide collects 104 from System for
#   other logs. [Provider Microsoft-Windows-Eventlog on the test PC ;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection]
chk('LOG-CLEARED', 'LOG', 'No event log was cleared', 'Medium', ['T1685.005'],
    'Clearing the Security log, or any other, removes the record of what an attacker did before. Windows writes one event when it happens: 1102 in the Security log, 104 in the System log. They stay until the log overwrites them.',
    'No findings', 'n/a', 'None',
    'Read-only. Each time a log was cleared is listed on the Running & Persistence tab (kind Log cleared), with when and by which account.', N,
    eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='VERIFIED: event 1102 (The audit log was cleared, Microsoft Learn) and MITRE ATT&CK T1685.005; INFERENCE: event 104 of the Event Log provider in the System log',
    refs=['https://attack.mitre.org/techniques/T1685/005/', 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102'])
# Sources of LOG-DNSCLIENT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off by default, about 1 MB. enabled=false; 1,052,672 bytes. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-dns-client-core_10.0.26100.*]
# - Records the names looked up. 3006/3008 carry the name; Microsoft collects 3008 for this purpose. [Provider
#   Microsoft-Windows-DNS-Client on the test PC ;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection]
# - no source found: "overwrites itself within minutes". No source found; depends on use.
chk('LOG-DNSCLIENT', 'LOG', 'DNS client log (operational) on', 'Low', ['T1071.004', 'T1568'],
    'Malware finds its servers by name. With the DNS client operational log on, the names this PC looked up, and when, are on record for an investigation; without it, they are nowhere on the PC.',
    'Microsoft-Windows-DNS-Client/Operational enabled', 'Off', 'Low',
    'A busy log: at its default 1 MB it holds only the most recent lookups, so raise its size for a longer history. It records every name looked up, which shows where users browse.', S,
    targets=[evle('Microsoft-Windows-DNS-Client/Operational')], toggle='DNS client log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
# Sources of LOG-USBDEVICES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off by default, about 1 MB. enabled=false. [Decoded manifest of DriverFrameworks-UserMode (26100)]
# - only partly so in 1.34.0: "records USB and other devices being connected". The events (1003, 2003, 2004, 2100 and
#   following) are about user-mode driver hosts. Microsoft collects 2004 to see user-mode drivers loaded for a device, as a
#   hint at BadUSB. [Provider Microsoft-Windows-DriverFrameworks-UserMode on the test PC ;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection]
# - no source found: Covers every device. All events name a user-mode driver host; from this it follows (inference, not
#   tested) that a device with only a kernel-mode driver leaves nothing here. [same provider]
# LOG-USBDEVICES, 1.35.0 (R-528): the events (1003, 2003, 2004, 2100 and on) are about user-mode driver hosts. A
# device with a kernel-mode driver only, such as a plain USB stick may be, can leave nothing here (from the event
# definitions; not tried). Event 6416 of LOG-AUD-TRACKING records each new external device.
chk('LOG-USBDEVICES', 'LOG', 'Device connection log (DriverFrameworks-UserMode) on', 'Low', ['T1091', 'T1052.001', 'T1200'],
    'USB drives and other devices are a way in and a way out. The DriverFrameworks-UserMode operational log records devices whose driver runs in user mode, which the System log does not show for every device. It does not cover every device: event 6416 (LOG-AUD-TRACKING) does.',
    'Microsoft-Windows-DriverFrameworks-UserMode/Operational enabled', 'Off', 'Low',
    'A small log (default 1 MB) that grows only when devices come and go.', S,
    targets=[evle('Microsoft-Windows-DriverFrameworks-UserMode/Operational')], toggle='Device connection log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
# Sources of LOG-PRINTSVC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Off by default. enabled=false. [Decoded manifest
#   C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-printing-spooler-core_10.0.26100.*]
# - Records drivers, printers and jobs. 316 driver added or updated, 300 printer created, 307 document printed with owner,
#   printer and pages. [Provider Microsoft-Windows-PrintService on the test PC]
# - was wrong in 1.34.0: "records the name of every printed document". If the policy "Allow job name in event logs" is
#   disabled or not configured, the job name is left out of the print event logs.
#   [C:\Windows\PolicyDefinitions\en-US\Printing.adml and Printing.admx, policy ShowJobTitleInEventLogs]
# LOG-PRINTSVC, 1.35.0 (R-528): the text said that the log holds the name of every printed document. It leaves the
# name out unless the policy "Allow job name in event logs" is on (ShowJobTitleInEventLogs = 1, Printing.admx and
# .adml of Windows 11 26H2).
chk('LOG-PRINTSVC', 'LOG', 'Print service log (operational) on', 'Low', ['T1547.012', 'T1068'],
    'Printer drivers have been a way to run code as SYSTEM (PrintNightmare). The PrintService operational log records printer drivers and printers being added, which is how such an attack shows; it also records print jobs.',
    'Microsoft-Windows-PrintService/Operational enabled', 'Off', 'Low',
    'A small log (default 1 MB). It records who printed, when and on which printer. The name of the document is left out unless the policy "Allow job name in event logs" is on. Every signed-in user can read it.', S,
    targets=[evle('Microsoft-Windows-PrintService/Operational')], toggle='Print service log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
# Sources of NET-DOTNETTLS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - The eight values, absent by default. same keys and names; default depends on the version an app targets (4.6 strong
#   crypto, 4.7 system TLS). [https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls]
chk('NET-DOTNETTLS', 'NET', '.NET Framework apps use the OS TLS defaults and strong cryptography', 'Medium', ['T1557', 'T1689'],
    'Apps built for older .NET Framework versions pick their own TLS versions and can fall back to TLS 1.0 or weak ciphers. These values make every .NET Framework app (64-bit and 32-bit, 2.0 and 4.x runtimes) follow the operating system TLS settings.',
    'SchUseStrongCrypto = 1 and SystemDefaultTlsVersions = 1 for v2.0.50727 and v4.0.30319, 64-bit and 32-bit',
    'Not set: depends on the version each app targets', 'Low',
    'Old .NET apps that talk to servers offering only TLS 1.0 or weak ciphers can stop connecting; restart those apps to pick up the change.', E,
    targets=[reg(p, n, 1) for p in NETFX for n in ('SchUseStrongCrypto', 'SystemDefaultTlsVersions')],
    basis='VERIFIED: Transport Layer Security best practices with the .NET Framework (registry values, both runtimes and both views)', refs=[R_DOTNETTLS])
# Sources of NET-SMBNTLMBLOCK, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - BlockNTLM, 24H2, exception list. Windows 11 24H2 and Server 2025; a list of exceptions exists.
#   [https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking]
# - Default False. BlockNTLM False. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('NET-SMBNTLMBLOCK', 'NET', 'SMB client blocks NTLM (Kerberos only)', 'Medium', ['T1187', 'T1557.001', 'T1550.002'],
    'An SMB client that still answers with NTLM can be lured to an attacker share that captures or relays the hash. Windows 11 24H2 can refuse NTLM for outbound SMB entirely.',
    'Set-SmbClientConfiguration -BlockNTLM $true', 'False (NTLM allowed)', 'High',
    'Shares that need NTLM stop working: NAS boxes and workgroup PCs with local accounts, and shares opened by IP address. Add exceptions with the "Block NTLM Server Exception List" policy.', N,
    targets=[smb('Client', 'BlockNTLM', True, def_=False)], applies={'minBuild': 26100},
    basis='VERIFIED: Block NTLM connections on SMB (Windows 11 24H2 and Windows Server 2025, Set-SmbClientConfiguration -BlockNTLM, exception list policy)', refs=[R_SMBNTLM, R_SMBHARD])
# Sources of NET-WPRANK, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Policy value, default 1. default 1. [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers]
# - was wrong in 1.34.0: Applies from 26100. 24H2 from 26100.8737 (KB5095093), 25H2 from 26200.8737.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers]
# - only partly so in 1.34.0: Absent = 1. not configured: the setting of the local administrator counts, else on.
#   [C:\Windows\PolicyDefinitions\Printing.admx/.adml]
# - Local value. Settings writes UseWindowsReadyPrintDriverRanking to the same key.
#   [C:\Windows\System32\SystemSettings.Handlers.dll (string search of the file, 26300.10251)]
# NET-WPRANK, finding of 1.35.0 (R-457): the ranking came with KB5095093 (26100.8737 and 26200.8737, June 23, 2026), so an
# older 24H2 passed without it. And while the policy is not set, the switch in Settings counts (Printing.adml: "the setting
# of the local administrator"), which is UseWindowsReadyPrintDriverRanking in the same key: off there, the check passed too.
chk('NET-WPRANK', 'NET', 'Windows prefers its own IPP class driver for printers (Windows Ready Print driver ranking)', 'Low', ['T1068'],
    'With Windows Ready Print driver ranking, Windows chooses the Microsoft IPP Class Driver for printers that support the Internet Printing Protocol, over the network or over USB, instead of a driver of the printer maker. Fewer third-party printer drivers run in the spooler. The Windows 11 26H2 security baseline sets it.',
    'UseWindowsReadyPrintDriverRankingGroupPolicy absent or 1', 'Enabled (1, the policy default)', 'Low',
    'Printers that support IPP get the Microsoft class driver when they are added; features only a maker\'s driver offers are not available for them.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking', 'UseWindowsReadyPrintDriverRankingGroupPolicy', 1, eff=1,
                 unset=(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking', 'UseWindowsReadyPrintDriverRanking'))],
    applies={'minBuild': 26100, 'minUpdate': {'date': '2026-06-23', 'builds': [{'build': 26100, 'ubr': 8737, 'kb': 'KB5095093'}, {'build': 26200, 'ubr': 8737, 'kb': 'KB5095093'}, {'build': 26300, 'ubr': 0}]}},
    basis='VERIFIED: Printing.admx of Windows 11 26H2, policy ConfigureWindowsReadyPrintDriverRanking (value UseWindowsReadyPrintDriverRankingGroupPolicy, 1 enabled, 0 disabled, supportedOn Windows 11 24H2); Policy CSP Printers (1, Enabled, the default); the Windows 11 26H2 security baseline (Enabled); INFERENCE: the value of the switch in Settings, from the names spoolsv.exe and the ADMX hold',
    refs=[R_PRINTCSP, R_BASE26])
# Sources of NET-WPP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Policy value WindowsProtectedPrintGroupPolicyState 1. ConfigureWindowsProtectedPrint, 24H2, same registry name.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers]
# - was wrong in 1.34.0: Not documented by Microsoft (basis). the ADMX defines it.
#   [C:\Windows\PolicyDefinitions\Printing.admx]
# - Off by default, removes third-party drivers. uninstalls printers with third-party drivers and deletes these drivers.
#   [https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode]
# - was wrong in 1.34.0: On only through the policy (check). it can be switched on under Settings > Printers & scanners. [same
#   page]
# NET-WPP, finding of 1.35.0 (R-477): the mode can be switched on in Settings (Printers & scanners), which the check did not
# see, as it read the policy alone. Settings keeps it as WindowsProtectedPrintMode in the same key (INFERENCE: the name is in
# spoolsv.exe and APMon.dll beside that of the policy; not switched on here, as that removes printers). The value of the
# policy is documented: Printing.admx has it.
chk('NET-WPP', 'NET', 'Windows protected print mode (review)', 'Low', ['T1068', 'T1547.012'],
    'Windows protected print mode runs printing on the modern print stack only and refuses third-party printer drivers, which removes the class of spooler driver bugs behind PrintNightmare.',
    'Configure Windows protected print = Enabled', 'Off', 'None',
    'Read-only. Turning it on uninstalls printers that use third-party drivers and deletes those drivers; check that your printers are Mopria certified first.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP', 'WindowsProtectedPrintGroupPolicyState', 1, cmp='in', ok=[1],
                 readonly=True, absentStatus='Info', unset=(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP', 'WindowsProtectedPrintMode'))],
    applies={'minBuild': 26100},
    basis='VERIFIED: Windows protected print mode (driver removal, Mopria), the enterprise policy page and Printing.admx (the policy value); INFERENCE: WindowsProtectedPrintMode is what Settings writes',
    refs=[R_WPP, R_WPPENT])
# Sources of NET-IPPS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - RequireIpps 1, default 0, from 26100.4770. KB5062660 [26100.4770], default 0.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers]
# - Texts. printers without IPPS are not installed. [C:\Windows\PolicyDefinitions\Printing.admx/.adml]
chk('NET-IPPS', 'NET', 'IPP printers installed only when they support IPPS', 'Low', ['T1040', 'T1557'],
    'IPP without TLS sends print jobs, and the documents in them, in clear text over the network, where anyone on the path can read or change them.',
    'RequireIpps = 1', 'Not set (0): IPP printers without IPPS can be installed', 'Medium',
    'Installing an IPP printer that does not support IPPS is refused. The policy page says nothing about printers installed before.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP', 'RequireIpps', 1, eff=0, cmp='in', ok=[1])],
    applies={'minBuild': 26100, 'minUbr': 4770},
    basis='VERIFIED: Policy CSP Printers, RequireIppsPolicy (0 default, Disabled; 1, only IPP printers which support IPPS can be installed; Windows 11, version 24H2 with KB5062660 [10.0.26100.4770] and later)',
    refs=[R_PRINTERSCSP])
# ================================================================ 1.19 additions (Windows 11 security gap research, 2026-12-11)
# Sources of PRIV-UIADESKTOP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableUIADesktopToggle, default 0. Same.
#   [https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
# - only partly so in 1.34.0: It concerns elevation prompts in general. It is about prompts used by a standard user.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions;
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration]
# Each was read on the Microsoft page in its refs; docs/REVIEW.md (1.19.0) lists what was looked at and left out.
# PRIV-UIADESKTOP, 1.35.0 (R-528): the policy is about the prompts of standard users (Policy CSP
# LocalPoliciesSecurityOptions). With ConsentPromptBehaviorUser = 0 (PRIV-UACUSER) no such prompt exists, and the
# value does nothing.
chk('PRIV-UIADESKTOP', 'PRIV', 'UIAccess programs cannot switch off the secure desktop for elevation', 'Medium', ['T1548.002'],
    'With EnableUIADesktopToggle = 1, a program that has UIAccess (an accessibility tool, or anything that can pass as one) turns off the secure desktop for the elevation prompts of standard users, so other programs on the desktop can see the prompt and send input to it.',
    'EnableUIADesktopToggle = 0', 'Disabled (0)', 'Low', 'Remote assistance tools that answer elevation prompts for the user stop doing so; the user answers them on the secure desktop.', E,
    targets=[reg(HK_POL_SYS, 'EnableUIADesktopToggle', 0, eff=0)],
    basis='VERIFIED: UAC settings and configuration ("Allow UIAccess applications to prompt for elevation without using the secure desktop": EnableUIADesktopToggle, 0 default disabled, 1 enabled)', refs=[R_UACSET])
# Sources of NET-TLSKEYMIN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - ClientMinKeyBitLength, default 1024, since 1507. Diffie-Hellman and PKCS keys, default 1024 bits.
#   [https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings]
# - RSA below 2048 on the way out. TLS server certificates with RSA keys shorter than 2048 bits are deprecated.
#   [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features]
chk('NET-TLSKEYMIN', 'NET', 'TLS clients refuse Diffie-Hellman and RSA keys shorter than 2048 bits', 'Low', ['T1557'],
    'Unless told otherwise, Schannel accepts 1024-bit Diffie-Hellman and RSA keys from servers. Keys that short are within reach of a well-funded attacker, and Microsoft has deprecated RSA keys under 2048 bits for TLS.',
    'ClientMinKeyBitLength >= 2048 for Diffie-Hellman and PKCS', 'Not set: 1024 bits minimum', 'Medium',
    'TLS connections to servers that still use 1024-bit keys fail; such servers are rare but turn up on old appliances and printers.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman', 'ClientMinKeyBitLength', 2048, eff=1024, cmp='ge'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\PKCS', 'ClientMinKeyBitLength', 2048, eff=1024, cmp='ge')],
    basis='VERIFIED: TLS registry settings (ClientMinKeyBitLength under KeyExchangeAlgorithms\\Diffie-Hellman and \\PKCS; if not configured, 1024 bits is the minimum; added in Windows 10 1507)', refs=[R_TLSREG])
# Sources of DATA-BLPINEXCEPT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value, 1703, absent = PIN rule stands. OSEnablePreBootPinExceptionOnDECapableDevice, Windows 10 1703 and later.
#   [C:\Windows\PolicyDefinitions\VolumeEncryption.admx]
# - was wrong in 1.34.0: Reference page. the setting is on this page (SystemDrivesEnablePreBootPinExceptionOnDECapableDevice),
#   not on policy-csp-bitlocker. [https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp]
# DATA-BLPINEXCEPT, 1.35.0 (R-528): the reference was the wrong page: the setting is in the BitLocker CSP
# (SystemDrivesEnablePreBootPinExceptionOnDECapableDevice), not in the Policy CSP.
chk('DATA-BLPINEXCEPT', 'DATA', 'Devices cannot opt out of the BitLocker startup PIN', 'Medium', ['T1005', 'T1200'],
    'The policy "Allow devices compliant with InstantGo or HSTI to opt out of pre-boot PIN" overrides a startup PIN that the BitLocker policy requires, so a stolen laptop unlocks with the TPM alone.',
    'OSEnablePreBootPinExceptionOnDECapableDevice absent or 0', 'Not set', 'Low', 'Devices that qualify keep asking for the startup PIN that the BitLocker policy requires.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\FVE', 'OSEnablePreBootPinExceptionOnDECapableDevice', 0, eff=0)], applies={'notFamilies': ['Home'], 'minBuild': 15063},
    basis='VERIFIED: BitLocker CSP (SystemDrivesEnablePreBootPinExceptionOnDECapableDevice; overrides the "Require startup PIN with TPM" options; Windows 11 21H2 and later, Pro, Enterprise, Education); VERIFIED: the Group Policy template VolumeEncryption.admx of Windows 10 22H2, supportedOn "At least Windows Server 2016, Windows 10 Version 1703" (read 2026-12-12)', refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp'])
# Sources of DATA-RECALLEXPORT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowRecallExport, default 0. default 0; Enterprise and Education; still marked Insider Preview.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai]
# - only partly so in 1.34.0: Region and restart. export exists in the European Economic Area only; the policy acts after a
#   restart. [https://learn.microsoft.com/en-us/windows/client-management/manage-recall]
chk('DATA-RECALLEXPORT', 'DATA', 'Recall snapshots cannot be exported', 'Low', ['T1113', 'T1005'],
    'Where it is offered, exporting Recall lets a user hand their snapshots and the index to an app or website. An attacker in the session, or a user tricked into it, gets the whole history of the screen.',
    'AllowRecallExport absent or 0', 'Not allowed (0)', 'Low', 'Recall export is not offered.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'AllowRecallExport', 0, eff=0)],
    applies={'minBuild': 26100, 'requiresFn': 'Test-PlRecallInstalled', 'requiresAbsent': 'Pass', 'requiresText': NO_RECALL},
    basis='VERIFIED: Policy CSP WindowsAI AllowRecallExport (0 default, not allowed; 1 allowed; Enterprise and Education in the European Economic Area)', refs=[R_WINAI])
# Sources of EXEC-EDGESSFILES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 stops users from keeping flagged downloads; Edge 77 and later; managed only. Same.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/preventsmartscreenpromptoverrideforfiles]
# - no source found: Works on Entra ID joined PCs. Entra ID join is not named.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/preventsmartscreenpromptoverrideforfiles]
chk('EXEC-EDGESSFILES', 'EXEC', 'Microsoft Edge SmartScreen download warnings cannot be bypassed', 'Medium', ['T1204.002', 'T1566.002'],
    'EXEC-EDGESS stops users clicking past SmartScreen warnings about sites. Downloads have a policy of their own: without it, a user can still keep a file that SmartScreen flagged as unverified.',
    'PreventSmartScreenPromptOverrideForFiles = 1', 'Not set: users can keep unverified downloads', 'Low',
    'Users cannot keep downloads that SmartScreen warns about. Edge honours the policy only on devices joined to a domain, joined to Microsoft Entra ID or enrolled in device management.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'PreventSmartScreenPromptOverrideForFiles', 1, eff=0)],
    applies={'managed': True, 'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT, 'why': 'Microsoft Edge ignores this policy elsewhere; EXEC-SMARTSCREEN covers SmartScreen in Windows itself.'},
    basis='VERIFIED: Microsoft Edge policy PreventSmartScreenPromptOverrideForFiles (REG_DWORD; enabled, users cannot ignore SmartScreen warnings about downloads; available only on managed Windows devices)', refs=[R_EDGEPOL + 'preventsmartscreenpromptoverrideforfiles'])
# Sources of EXEC-EDGEPUA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 = on; not configured = users choose; Edge 80 and later. Same.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenpuaenabled]
# - no source found: Works on Entra ID joined PCs. Entra ID join is not named.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenpuaenabled]
chk('EXEC-EDGEPUA', 'EXEC', 'Microsoft Edge SmartScreen blocks potentially unwanted apps', 'Low', ['T1204.002'],
    'Edge can block downloads of potentially unwanted apps (bundleware, adware, crypto-miners); left to the user, it is off.',
    'SmartScreenPuaEnabled = 1', 'Not set: users choose, off unless they turn it on', 'Low',
    'Some free-software installers with bundled offers are blocked in Edge. Edge honours the policy only on devices joined to a domain, joined to Microsoft Entra ID or enrolled in device management.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'SmartScreenPuaEnabled', 1, eff=0)],
    applies={'managed': True, 'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT, 'why': 'Microsoft Edge ignores this policy elsewhere; AV-PUA blocks potentially unwanted apps in Microsoft Defender itself.'},
    basis='VERIFIED: Microsoft Edge policy SmartScreenPuaEnabled (REG_DWORD; enabled, PUA blocking on; not configured, users choose; available only on managed Windows devices)', refs=[R_EDGEPOL + 'smartscreenpuaenabled'])
EDGE_POL = r'HKLM\SOFTWARE\Policies\Microsoft\Edge'
CHROME_POL = r'HKLM\SOFTWARE\Policies\Google\Chrome'
# Test-PlChromeInstalled: chrome.exe in App Paths (of the computer or the user) or in the Program Files folders.
NO_CHROME_TEXT = 'Google Chrome is not installed on this PC.'
R_CHROMEPOL = 'https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/'
R_T1176 = 'https://attack.mitre.org/techniques/T1176/001/'
# Sources of EXEC-EDGEEXT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - BlockExternalExtensions 1, Edge 88, read at start. Same.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/blockexternalextensions]
# - ExtensionDeveloperModeSettings 0 allow, 1 disallow, Edge 128. Same.
#   [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/extensiondevelopermodesettings]
chk('EXEC-EDGEEXT', 'EXEC', 'Microsoft Edge loads no extension that other software installs, and no unpacked one', 'Medium', ['T1176.001'],
    'Software can add an extension to Edge by writing to the registry or a preference file, without the user installing it, and developer mode lets anyone load an unpacked extension from a folder. An extension can read every page the user opens, with passwords and session cookies.',
    'BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow)', 'Not set: both allowed', 'Low',
    'Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the store, and those an administrator sets by policy, keep working.', S,
    targets=[reg(EDGE_POL, 'BlockExternalExtensions', 1, eff=0), reg(EDGE_POL, 'ExtensionDeveloperModeSettings', 1, eff=0)],
    applies={'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT},
    basis='VERIFIED: Microsoft Edge policies BlockExternalExtensions (REG_DWORD, 1 blocks external extensions; Edge 88 and later; read at browser start) and ExtensionDeveloperModeSettings (0 allow, 1 disallow; Edge 128 and later); neither page limits the policy to managed devices',
    refs=[R_EDGEPOL + 'blockexternalextensions', R_EDGEPOL + 'extensiondevelopermodesettings', R_T1176])
# Sources of EXEC-CHROMEEXT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - BlockExternalExtensions, Chrome 80, no dynamic refresh. Same; no limit to managed devices.
#   [https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/BlockExternalExtensions.yaml]
# - ExtensionDeveloperModeSettings, Chrome 128, 1 disallow. Same.
#   [https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionDeveloperModeSettings.yaml]
# - Registry key Software\Policies\Google\Chrome, HKLM or HKCU. Base key for Chrome policies; the two policies themselves are
#   not named in the extract. [search extract of https://www.chromium.org/administrators/complex-policies-on-windows/ and the
#   Chromium policy list]
chk('EXEC-CHROMEEXT', 'EXEC', 'Google Chrome loads no extension that other software installs, and no unpacked one', 'Medium', ['T1176.001'],
    'As in Edge: software can add an extension to Chrome through the registry or a preference file, and developer mode loads unpacked extensions from a folder. An extension can read every page the user opens, with passwords and session cookies.',
    'BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow)', 'Not set: both allowed', 'Low',
    'Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the Chrome Web Store, and those an administrator sets by policy, keep working.', S,
    targets=[reg(CHROME_POL, 'BlockExternalExtensions', 1, eff=0), reg(CHROME_POL, 'ExtensionDeveloperModeSettings', 1, eff=0)],
    applies={'requiresFn': 'Test-PlChromeInstalled', 'requiresText': NO_CHROME_TEXT},
    basis='VERIFIED: Chromium policy definitions BlockExternalExtensions (Chrome 80 and later; true blocks external extensions) and ExtensionDeveloperModeSettings (Chrome 128 and later; 0 allow, 1 disallow); neither is limited to managed devices. INFERENCE: the registry key, by the layout of the Chrome policies Palisade already reads (ExtensionInstallForcelist)',
    refs=[R_CHROMEPOL + 'BlockExternalExtensions.yaml', R_CHROMEPOL + 'ExtensionDeveloperModeSettings.yaml', R_T1176])
# Sources of LOG-AUD-WFP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Subcategory name(s) and GUID(s). Every name and GUID of the check is listed with exactly this pairing. [auditpol /list
#   /subcategory:* /v on the test PC (Windows 11 26H2)]
# - Default No Auditing; Failure recommended on workstations; volume High. As stated.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection]
# - was wrong in 1.34.0: "5157, 5031 ... with the program and both addresses". Only 5157 has program and both addresses; 5031
#   has just profile and program.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5031
#   ;
#   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157]
# - no source found: "every connection the firewall blocked ... shows scans". Dropped packets are 5152 in Filtering Platform
#   Packet Drop, which this check does not audit; Microsoft prefers 5157 because it holds almost the same with fewer events.
#   That scans show up in 5157 was not found; the stealth filters that drop them are described, without the event they give.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-packet-drop
#   ;
#   https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation]
# LOG-AUD-WFP, 1.35.0 (R-528): event 5031 holds the program and the profile only, not the addresses, and a packet
# dropped by the filters of a closed port is 5152 of another subcategory, so "every connection" and "shows scans" said
# too much (Audit Filtering Platform Connection, Microsoft Learn).
chk('LOG-AUD-WFP', 'LOG', 'Audit: blocked network connections (Filtering Platform Connection)', 'Medium', ['T1686.003', 'T1046'],
    'Failure events of Filtering Platform Connection record a connection that the firewall blocked with the program and both addresses (5157), and a program that was kept from accepting connections (5031), which shows blocked command-and-control traffic.',
    'Filtering Platform Connection: Failure', 'No Auditing', 'Low',
    'On a PC that blocks a lot of inbound traffic this fills the Security log quickly. Size the Security log accordingly (LOG-SIZESEC).', S,
    targets=[aud('{0CCE9226' + G, 'Filtering Platform Connection', 2)], admin=True,
    basis='VERIFIED: Audit Filtering Platform Connection (workstations: Failure yes; failure events are much more important than success events); subcategory GUID per Ntsecapi auditing constants', refs=[R_AUDWFP, R_AUDGUID])
# Sources of AV-BRUTEFORCE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0/1/2/4. as claimed; 1607+. [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp]
# - only partly so in 1.34.0: An address on the network that keeps failing is blocked. by default addresses of the local
#   network are NOT blocked, and blocking starts only after a two-week learning period.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (BruteForceProtectionLocalNetworkBlocking,
#   BruteForceProtectionSkipLearningPeriod)]
# - no source found: RDP, SMB. the CSP says sign-ins and sessions; no protocol named.
chk('AV-BRUTEFORCE', 'AV', 'Defender brute-force protection not switched off', 'Medium', ['T1110', 'T1021.001'],
    'Brute-force protection detects and blocks attempts to force sign-ins and sessions (RDP, SMB) from other devices. Switching it off (4) is a step an attacker takes before guessing passwords over the network.',
    'BruteForceProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted', 'Not configured (0): the engine default applies', 'Low',
    'Repeated failed sign-ins from one address get that address blocked for a while.', E,
    targets=[mp('BruteForceProtectionConfiguredState', 1, ok=[0, 1, 2], def_=0)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP BehavioralNetworkBlocks/BruteForceProtection (0 not configured, engine default; 1 block; 2 audit; 4 off); Set-MpPreference -BruteForceProtectionConfiguredState', refs=[R_DEFCFGCSP, R_MPPREF])
# Sources of AV-REMOTEENC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0/1/2/4 and meaning. detects and blocks replacing local files with encrypted versions from another device; block time 0 =
#   internal logic. [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp]
chk('AV-REMOTEENC', 'AV', 'Defender remote encryption protection not switched off', 'Medium', ['T1486'],
    'Remote encryption protection detects and blocks attempts from another device to replace local files with encrypted copies over the network, which is how ransomware on one PC encrypts the shares of others.',
    'RemoteEncryptionProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted', 'Not configured (0): the engine default applies', 'Low',
    'A device that writes encrypted copies over files on this PC can be blocked from connecting for a while.', E,
    targets=[mp('RemoteEncryptionProtectionConfiguredState', 1, ok=[0, 1, 2], def_=0)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP BehavioralNetworkBlocks/RemoteEncryptionProtection (0 not configured, 1 block, 2 audit, 4 off); Set-MpPreference -RemoteEncryptionProtectionConfiguredState', refs=[R_DEFCFGCSP, R_MPPREF])
NIS_PARSERS = ['DisableTlsParsing', 'DisableHttpParsing', 'DisableDnsParsing', 'DisableDnsOverTcpParsing', 'DisableSshParsing',
               'DisableRdpParsing', 'DisableFtpParsing', 'DisableSmtpParsing', 'DisableDatagramProcessing', 'DisableInboundConnectionFiltering']
# Sources of AV-NISPARSERS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - All default 0 (inspected). 1607+, DisableDatagramProcessing 1709+.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp]
# - DisableQuicParsing and EnableDnsSinkhole deprecated. both carry the deprecation note.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp]
chk('AV-NISPARSERS', 'AV', 'Network protection inspects every protocol it supports', 'Medium', ['T1071.001', 'T1685'],
    'Network protection and the network inspection system read TLS, HTTP, DNS, SSH, RDP, FTP and SMTP traffic and UDP datagrams. Each can be switched off on its own, which leaves that traffic unchecked while network protection still reads as on.',
    ', '.join(NIS_PARSERS) + ' all False', 'All False (inspected)', 'Low', 'Inspection costs a little network throughput.', E,
    targets=[mp(n, False, def_=False) for n in NIS_PARSERS], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (network protection inspects TLS traffic by default; DisableDatagramProcessing, UDP inspection) and Defender CSP (each parsing setting, 0 default enabled); DisableQuicParsing and EnableDnsSinkhole are deprecated and left out', refs=[R_MPPREF, R_DEFCFGCSP])
# Sources of RA-RDPLOCKDISC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value, default (lock screen), effect. As stated.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices ;
#   C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml]
# - was wrong in 1.34.0: Only Windows 11 (minBuild 22000). The CSP lists Windows 10 2004 [10.0.19041.4474] and later; the
#   other page Windows 10 21H2 or later with KB5039211 of June 2024 (19044.4529, 19045.4529).
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices ;
#   https://learn.microsoft.com/en-us/azure/virtual-desktop/configure-session-lock-behavior]
# - 22000.2960, 22621.3593, 22631.3593. KB5037770 and KB5037771; the release table lists KB5037771 for 22631.3593 as well,
#   which backs the inference on 23H2.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices ;
#   https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information]
# - only partly so in 1.34.0: "signed in with a password". Legacy authentication also covers certificates and smart cards.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices]
# RA-RDPLOCKDISC, finding of 1.35.0 (R-459): Windows 10 has the setting as well. The Policy CSP lists it from 2004 on
# (19041.4474, a preview update whose notes do not mention it); the page on Remote Desktop session locks says 21H2 and later
# with KB5039211 (19044.4529 and 19045.4529, June 11, 2024). Decision: the later one, which both agree on. The ADMX file of
# 26H2 says "Windows 11 22H2", so the sources differ; not tried on Windows 10.
chk('RA-RDPLOCKDISC', 'RA', 'A locked Remote Desktop session is disconnected', 'Low', ['T1021.001', 'T1563.002'],
    'When a remote session signed in with a password, a certificate or a smart card locks, Windows normally shows the lock screen of the remote PC, which anyone at the client can keep trying to unlock. Disconnecting the session instead ends it at the client and makes a sign-in with credentials necessary again.',
    'fDisconnectOnLockLegacy = 1', 'Not set: the remote lock screen is shown', 'Low', 'Locking a remote session disconnects it; signing in again reconnects to the same session.', S,
    targets=[reg(HK_TSPOL, 'fDisconnectOnLockLegacy', 1, eff=0)],
    applies={'minBuild': 19044, 'notFamilies': ['Home'], 'minUpdate': {'date': '2024-05-14', 'builds': [{'build': 19044, 'ubr': 4529, 'kb': 'KB5039211', 'date': '2024-06-11'}, {'build': 19045, 'ubr': 4529, 'kb': 'KB5039211', 'date': '2024-06-11'}, {'build': 22000, 'ubr': 2960, 'kb': 'KB5037770'}, {'build': 22621, 'ubr': 3593, 'kb': 'KB5037771'}, {'build': 22631, 'ubr': 3593, 'kb': 'KB5037771'}]}},
    basis='VERIFIED: Policy CSP RemoteDesktopServices DisconnectOnLockLegacyAuthn (fDisconnectOnLockLegacy; Windows 11 24H2, 22H2 with KB5037771 [10.0.22621.3593] and 21H2 with KB5037770 [10.0.22000.2960]) and Remote Desktop session lock behavior (Windows 10 21H2 and later with KB5039211); INFERENCE: 23H2 with the same update as 22H2, the two sharing their revisions (1.24.0; before, 21H2 was left out and any 23H2 counted)', refs=[R_RDSCSP])
# Sources of NET-NTLMV1SSO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - BlockNtlmv1SSO, default Enforce from October 13, 2026. 0 audit, 1 enforce; only where Credential Guard is off; events 4024
#   and 4025; Windows 11 24H2 and later. [https://support.microsoft.com/help/5066470]
# - Build list. 26100/26200/26300.9711 KB5127648, 28000.3231 KB5127646.
#   [https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information]
chk('NET-NTLMV1SSO', 'NET', 'NTLMv1 derived credentials blocked for single sign-on', 'Medium', ['T1557.001', 'T1003'],
    'Even with NTLMv1 removed, credentials derived for NTLMv1 can still be used for single sign-on through MS-CHAPv2 and some legacy protocols, which gives an attacker a crackable hash. BlockNtlmv1SSO = 0 keeps that path open (audit only).',
    'BlockNtlmv1SSO absent or 1', 'Not set: enforced (1) from the October 13, 2026 update where Credential Guard is off', 'Low',
    'Apps that still use NTLMv1 single sign-on, such as MS-CHAPv2 VPNs and Wi-Fi without Credential Guard, ask for credentials or fail.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'BlockNtlmv1SSO', 1, eff=None, cmp='in', ok=[1], absentStatus='Warn', effRules=[{'minUpdate': _B2026_10, 'eff': 1}])], applies={'minBuild': 26100},
    basis='VERIFIED: KB5066470 (BlockNtlmv1SSO under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0; 0 audit, 1 enforce; a PC with the security update of October 13, 2026 or later enforces while the value is not set, one without it audits); the builds of that update from the Windows 11 release information', refs=[R_NTLM1, R_WIN11REL])
# Sources of NET-NTLMSIGN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - ClientAllowUnsignedNtlm, REG_DWORD, default 0. under Lsa\MSV1_0, default 0; CVE-2026-118737.
#   [https://support.microsoft.com/help/5135557]
# - Build list of November 10, 2026. all nine builds and KB numbers are right.
#   [https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information ;
#   https://learn.microsoft.com/en-us/windows/release-health/release-information]
# - no source found: No restart. said for ServerRequireNtlmSign only. [https://support.microsoft.com/help/5135557]
# 1.33.0: NTLM signing (CVE-2026-118737), ReFS on removable disks, and the tools malware takes from the user
# NET-NTLMSIGN, 1.35.0 (R-528): KB5135557 says "no restart" for ServerRequireNtlmSign only; for this value it is an
# inference. A PC with hotpatches showed .9911 in November 2026 (KB5132043), below the .9974 asked for here; whether
# that hotpatch holds the change is not stated, so such a PC is told that the update is missing until its next
# baseline update.
chk('NET-NTLMSIGN', 'NET', 'NTLM connections of this PC offer signing', 'Medium', ['T1557.001'],
    'Since the update of November 10, 2026 Windows offers real message signing on every NTLM connection it makes, so that a sign-in passed on by an attacker in the middle (NTLM relay) can be refused. ClientAllowUnsignedNtlm = 1 switches that off again; Microsoft describes it for temporary compatibility only.',
    'ClientAllowUnsignedNtlm absent or 0', 'Not set: signing is offered', 'Low',
    'Proxies, single sign-on products and older devices whose NTLM does not follow the specification may refuse the sign-in again; they need an update from their maker.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'ClientAllowUnsignedNtlm', None, eff=0, cmp='in', ok=[0])], applies={'minUpdate': _NTLM_2026_11},
    basis='VERIFIED: KB5135557 (ClientAllowUnsignedNtlm under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0, REG_DWORD, 0 default, 1 for temporary compatibility); the builds from the page of each update of November 10, 2026', refs=[R_NTLMSIGN, R_WIN11REL])
# Sources of NET-NTLMSIGNSRV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - ServerRequireNtlmSign 1, default 0, no restart. same; servers will require it in May 2027.
#   [https://support.microsoft.com/help/5135557]
# - only partly so in 1.34.0: Look first at events 4023. the events exist only with NTLM enhanced auditing.
#   [https://support.microsoft.com/help/5135557]
# - Where enhanced auditing exists. Windows 11 24H2, Server 2019 and later; not Windows 10 and not 23H2.
#   [https://support.microsoft.com/en-us/topic/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025-b7ead732-6fc5-46a3-a943-27a4571d9e7b]
# NET-NTLMSIGNSRV, 1.35.0 (R-528): the events 4023 come with the enhanced NTLM auditing of Windows 11 24H2, so Windows
# 10 and 23H2 never write them, and the text sent everybody there (KB5135557, KB5064479). Anonymous and guest sign-ins
# are exempt.
chk('NET-NTLMSIGNSRV', 'NET', 'Incoming NTLM connections must be signed', 'Medium', ['T1557.001', 'T1021'],
    'A PC that accepts NTLM sign-ins without signing (file sharing, remote management) can be the target of a relay: an attacker passes on the sign-in of someone else and acts in their name. With ServerRequireNtlmSign = 1 Windows refuses clients that do not sign. Microsoft announced this as the default of servers for May 2027.',
    'ServerRequireNtlmSign = 1', 'Not set (0): signed and unsigned clients are accepted', 'High',
    'Clients and devices without NTLM signing can no longer sign in to this PC. On Windows 11 24H2 and later look first at the events 4023 of the log Microsoft-Windows-NTLM/Operational, which show the clients that do not sign; earlier releases do not record them.', S,
    targets=[reg(HK_LSA + r'\MSV1_0', 'ServerRequireNtlmSign', 1, eff=0)], applies={'minUpdate': _NTLM_2026_11},
    basis='VERIFIED: KB5135557 (ServerRequireNtlmSign under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0, REG_DWORD, 0 default, 1 rejects unsigned clients, recommended once auditing confirms readiness; no restart); the builds from the page of each update of November 10, 2026', refs=[R_NTLMSIGN, R_WIN11REL])
# 1.34.0: protections that monthly updates turned on since 2024, each with a value that switches it off again. The
# value is the finding: Windows needs none of them, so no release condition is needed where "not set" is safe.
R_RDPWARN = 'https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings'
R_RDPFILEGP = 'https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy'
R_MSIREPAIR = 'https://support.microsoft.com/help/5043080'
R_TDI = 'https://support.microsoft.com/help/5106257'
R_ICONS = 'https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/06/custom-folder-icons-or-localized-folder-names-might-not-appear-after-installing-the-june-2026-window'
R_CLFS = 'https://support.microsoft.com/help/5056852'
R_FSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem'
R_WUFB = 'https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb'
R_APPMGMTCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement'
R_BATCHLOCK = 'https://support.microsoft.com/help/5083631'
# Sources of RA-RDPFILEWARN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Key, name, REG_DWORD, 1 = old dialog, temporary, April 2026. As stated.
#   [https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings]
# - only partly so in 1.34.0: "Files signed by a publisher the test PC trusts are not held up". Only files signed with a
#   certificate whose thumbprint is in the policy on trusted .rdp publishers skip the dialog; other validly signed files still
#   show it.
#   [https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy]
# - no source found: Any other value (0, 2) leaves the new dialog on. No source found.
# RA-RDPFILEWARN, 1.35.0 (R-535): a PC without the update of April 14, 2026 shows the old dialog although the value is not
# set, and passed. It is now asked for that update first (builds: Windows 11 and Windows 10 release information, Microsoft
# Learn, 2026-04 B). And not every validly signed file opens without the dialog: only one whose certificate the policy on
# trusted .rdp publishers names (Manage .rdp file security settings with Group Policy).
chk('RA-RDPFILEWARN', 'RA', 'The warning before an .rdp file connects is not switched back', 'High', ['T1566.001', 'T1204.002'],
    'An .rdp file from a message can connect this PC to a server of an attacker and hand it the drives, the clipboard and the smart cards of the user. Since the update of April 14, 2026 Windows shows who made the file and leaves every such redirection off until the user allows it. RedirectionWarningDialogVersion = 1 brings the old dialog back.',
    'RedirectionWarningDialogVersion absent or not 1', 'Not set: the new dialog', 'Low',
    'Users see the new dialog and tick what a connection may use. Microsoft calls the value temporary and may remove it.', E,
    targets=[reg(HK_TSPOL + r'\Client', 'RedirectionWarningDialogVersion', None, eff=2, cmp='in', ok=[0, 2])],
    applies={'minUpdate': {'date': '2026-04-14', 'builds': [
        {'build': 14393, 'ubr': 9060, 'kb': 'KB5082198'}, {'build': 17763, 'ubr': 8644, 'kb': 'KB5082123'}, {'build': 19044, 'ubr': 7184, 'kb': 'KB5082200'},
        {'build': 19045, 'ubr': 7184, 'kb': 'KB5082200'}, {'build': 22631, 'ubr': 6936, 'kb': 'KB5082052'}, {'build': 26100, 'ubr': 8246, 'kb': 'KB5083769'},
        {'build': 26200, 'ubr': 8246, 'kb': 'KB5083769'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 1836, 'kb': 'KB5083768'}]}},
    basis='VERIFIED: Understanding security warnings when opening Remote Desktop files (the key, the value name, REG_DWORD, 1 for the previous dialog, meant to be temporary); INFERENCE: any other value leaves the new dialog on',
    refs=[R_RDPWARN])
# Sources of RA-RDPUNSIGNED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowUnsignedFiles = 0, message, rdpsign.exe. As stated.
#   [https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy
#   ; C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml]
# - Typed connections still work. They depend on the policy for valid publishers and default settings.
#   [C:\Windows\PolicyDefinitions\en-US\TerminalServer.adml]
# - Recommended to every organization that can. As one of three settings of the high-security configuration.
#   [https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy]
chk('RA-RDPUNSIGNED', 'RA', 'Unsigned .rdp files are blocked', 'Medium', ['T1566.001', 'T1204.002'],
    'Phishing with .rdp files needs no exploit: the user opens the file and confirms. With this policy Remote Desktop Connection refuses a file that nobody signed or whose signer Windows does not trust. Microsoft recommends it to every organization whose environment allows it.',
    'AllowUnsignedFiles = 0', 'Not set: unsigned files open after a warning', 'Medium',
    'Saved .rdp files that are not signed stop opening, also ones the user made. Connections typed into Remote Desktop Connection still work. Sign the files you hand out with rdpsign.exe.', S,
    targets=[reg(HK_TSPOL, 'AllowUnsignedFiles', 0, eff=1)],
    basis='VERIFIED: Manage RDP file security settings with Group Policy ("Allow .rdp files from unknown publishers", disabled in the configuration for high security) and TerminalServer.admx (AllowUnsignedFiles, enabled 1, disabled 0)',
    refs=[R_RDPFILEGP, R_TSCSP])
# Sources of PRIV-MSIREPAIR, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DisableLUAInRepair and SecureRepairPolicy exist. Both names are in the file. [C:\Windows\System32\msi.dll]
# - was wrong in 1.34.0: Windows asks at every repair. Since the September 2025 update only when the package has an elevated
#   custom action; refined again on October 28, 2025. [search extract of support.microsoft.com, Unexpected UAC prompts when
#   running MSI repair operations (page answers 403)]
# - only partly so in 1.34.0: The exemption list. SecureRepairPolicy = 2 with the key SecureRepairWhitelist; on 24H2 and 25H2
#   from March 26, 2026 it is SecureRepairAllowlist. msi.dll of 26H2 holds both key names under
#   Policies\Microsoft\Windows\Installer. [same extract; C:\Windows\System32\msi.dll]
# - no source found: KB5043080 text. 403, not read. [https://support.microsoft.com/help/5043080]
# PRIV-MSIREPAIR, 1.35.0 (R-528): the text described the update of August 2025. Since that of September 2025 only a
# package with an elevated custom action asks, refined again on October 28, 2025. The list of exempted products is
# SecureRepairWhitelist, and SecureRepairAllowlist on 24H2 and 25H2 since March 26, 2026 (both names are in msi.dll of
# 26H2; Unexpected UAC prompts, Microsoft Support).
chk('PRIV-MSIREPAIR', 'PRIV', 'Repairing an installed program asks for administrator rights', 'High', ['T1548.002', 'T1068'],
    'A repair of an installed MSI package runs parts of it as SYSTEM, and any user can start one. Flaws in such packages gave users administrator rights (CVE-2025-50173 among them). Since the update of September 2024 Windows asks for administrator credentials first. DisableLUAInRepair = 1 takes that prompt away.',
    'DisableLUAInRepair absent or 0', 'Not set: Windows asks, since September 2025 only for a package with an elevated custom action', 'Medium',
    'Programs that repair themselves for users without administrator rights show the prompt again. Microsoft offers a list of exempted products for those (SecureRepairPolicy = 2), which keeps the prompt for everything else.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'DisableLUAInRepair', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5043080 (the prompt, and DisableLUAInRepair = 1 to turn it off) and Unexpected UAC prompts when running MSI repair operations (CVE-2025-50173, the list of exempted products)',
    refs=[R_MSIREPAIR, 'https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/unexpected-uac-prompts-when-running-msi-repair-operations-after-installing-the-august-2025-windows-s'])
# Sources of NET-TDI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Values 0-3, default 2. default 2 blocks and logs, from the July 14, 2026 updates.
#   [https://support.microsoft.com/help/5106257]
# - was wrong in 1.34.0: Applies to every build and update. the protection starts with the July 14, 2026 updates. [same page]
# - no source found: Restart needed; some VPN clients break. neither is stated; event 16003 comes once per restart. [same
#   page]
# - Read by afd.sys. AfdTdiUnknownProviderValidationLevel. [C:\Windows\System32\drivers\afd.sys (string search of the file,
#   26300.10251)]
# NET-TDI, finding of 1.35.0 (R-456): the protection came with the updates of July 14, 2026 (KB5106257). An older PC has the
# value absent as well, blocks nothing, and passed. Every build and KB number here was looked up in the release history of
# Windows 10 and 11 (Microsoft Learn, release health). 26300 had the change from its first release on.
chk('NET-TDI', 'NET', 'Unregistered network transports stay blocked', 'Medium', ['T1068'],
    'A transport driver for the old TDI interface that never registered with it can be used to attack the socket driver of Windows (afd.sys). Since the update of July 14, 2026 Windows blocks such transports. AfdTdiUnknownProviderValidationLevel = 0 or 1 lets them through again.',
    'AfdTdiUnknownProviderValidationLevel absent, 2 or 3', 'Not set (2): unregistered transports are blocked and logged', 'Low',
    'Software with an old network driver, such as some VPN clients, can lose its connections. The System log names the driver in event 16003 of AFD.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\AFD\Parameters', 'AfdTdiUnknownProviderValidationLevel', None, eff=2, cmp='in', ok=[2, 3])], reboot=True,
    applies={'minUpdate': {'date': '2026-07-14', 'builds': [
        {'build': 14393, 'ubr': 9339, 'kb': 'KB5099535'}, {'build': 17763, 'ubr': 9020, 'kb': 'KB5099538'}, {'build': 19044, 'ubr': 7548, 'kb': 'KB5099539'},
        {'build': 19045, 'ubr': 7548, 'kb': 'KB5099539'}, {'build': 22631, 'ubr': 7376, 'kb': 'KB5099414'}, {'build': 26100, 'ubr': 8875, 'kb': 'KB5101650'},
        {'build': 26200, 'ubr': 8875, 'kb': 'KB5101650'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 2525, 'kb': 'KB5101649'}]},
        'why': 'Without that update Windows lets unregistered transports through, whatever the value says.'},
    basis='VERIFIED: KB5106257 (the key, the value name, REG_DWORD; 0 ignore, 1 log only, 2 block unregistered providers, the default, 3 block all; Microsoft recommends 2 or higher); INFERENCE: the driver reads the value when Windows starts, and that some VPN clients are affected; VERIFIED: the updates of July 14, 2026 in the release history of Windows',
    refs=[R_TDI])
# Sources of EXEC-REMOTEICON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Absent or 0 = protections on; what each value restores. Same; came with the updates of June 9, 2026.
#   [C:\Windows\PolicyDefinitions\WindowsExplorer.admx; support.microsoft.com, custom folder icons after the June 2026 update]
chk('EXEC-REMOTEICON', 'EXEC', 'Explorer does not load icons from other PCs or write outside a drop folder', 'Medium', ['T1187', 'T1204.002'],
    'A shortcut or a desktop.ini file whose icon lies on a server of an attacker makes Explorer sign in to that server as soon as the folder is shown, which hands over an NTLM response. Windows blocks such icons, since June 2026 also those of folders from the internet, and refuses file names in dropped or pasted files that lead out of the chosen folder. Two policies switch these protections off.',
    'EnableShellShortcutIconRemotePath and AllowAllCopyFGDDestinations absent or 0', 'Not set: both protections on', 'Low',
    'Shortcuts and folders on servers outside the trusted and intranet zones show standard icons and names. Adding a server you manage to Trusted Sites is the narrower way to get them back.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'EnableShellShortcutIconRemotePath', None, eff=0, cmp='in', ok=[0]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'AllowAllCopyFGDDestinations', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: Custom folder icons or localized folder names might not appear after installing the June 2026 update (the first policy restores the earlier behaviour); WindowsExplorer.admx of Windows 11 26H2 (both value names, enabled 1, disabled 0, and what each does)',
    refs=[R_ICONS])
# Sources of PLAT-CLFS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: Absent = on by default. absent or 1 means "use the local setting": the value Mode decides.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem ;
#   https://support.microsoft.com/help/5056852]
# - was wrong in 1.34.0: Absent = on by default. Mode = 3 (turned off by Windows itself), EnforcementTransitionPeriod 10368000
#   s (120 days; KB says 90). [HKLM\SYSTEM\CurrentControlSet\Services\CLFS\Authentication on the test PC (26300.10251), read
#   as administrator]
# - 24H2 and later. only with updates of October 28, 2025 or later.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem ;
#   https://support.microsoft.com/help/5056852]
# PLAT-CLFS, finding of 1.35.0 (R-442): the check of 1.34.0 read the policy alone. Not set, or 1, only says "use the
# setting of the PC" (Policy CSP FileSystem), and that is Services\CLFS\Authentication, Mode (KB5056852: 0 enforced,
# 1 learning, 2 off by an administrator, 3 off by Windows). Proof: the Windows 11 26H2 test PC has Mode 3, and the check passed.
# Decision: Get-PlClfsRuntime reads Mode. 3 is a warning, not a failure: Windows chose it, and no policy value turns it on
# again. A PC without the update of October 28, 2025 has no Mode, so no build number is needed here. That key also holds the
# secret the files are signed with: nothing but Mode is ever read from it.
chk('PLAT-CLFS', 'PLAT', 'Common log files are checked before Windows reads them', 'Medium', ['T1068'],
    'The Common Log File System driver has been used again and again to get SYSTEM rights with a crafted log file, also by ransomware groups. Windows 11 now signs these files with a key of the PC and refuses one that was changed outside the driver. The policy ClfsAuthenticationChecking = 0 turns that off.',
    'ClfsAuthenticationChecking absent or 1, and the driver enforces or learns (Mode 0 or 1)', 'Not set: the setting of the PC, which starts by learning; Windows can turn it off', 'Low',
    'A log file moved here from another PC opens only after fsutil clfs authenticate. Whether the driver is still learning, enforcing or off is in the value Mode under Services\\CLFS\\Authentication, which only administrators can read.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Policies', 'ClfsAuthenticationChecking', None, eff=1, cmp='in', ok=[1])],
    applies={'minBuild': 26100, 'why': 'Windows signs its common log files on Windows 11 24H2 and later only.'}, runtimeFn='Get-PlClfsRuntime',
    basis='VERIFIED: Policy CSP FileSystem ClfsAuthenticationChecking (Windows 11 24H2 and later), KB5056852 (what it protects, Mode 0 enforced, 1 learning, 2 off by an administrator, 3 off by Windows) and FileSys.admx (key and value name)',
    refs=[R_CLFS, R_FSCSP])
# Sources of EXEC-MSIXSS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Absent or 1 = checked, 0 = not, from 26100. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement;
#   C:\Windows\PolicyDefinitions\AppxPackageManager.admx]
# - only partly so in 1.34.0: No edition limit. Lists Enterprise, Education and IoT Enterprise, not Pro.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement]
# EXEC-MSIXSS, 1.35.0 (R-528): the Policy CSP lists Enterprise, Education and IoT Enterprise. Whether Pro and Home
# read the value is not stated. The check only asks that the value does not switch the test off, which is right for
# every edition.
chk('EXEC-MSIXSS', 'EXEC', 'SmartScreen checks app packages from the internet', 'Medium', ['T1204.002', 'T1553.005'],
    'MSIX packages opened from a web page install a program with a few clicks, and signed ones have carried malware. Windows asks SmartScreen about the address of a package first. EnableMsixSmartScreenCheck = 0 leaves that out.',
    'EnableMsixSmartScreenCheck absent or 1', 'Not set: checked', 'Low', 'No package that SmartScreen knows as safe is affected. Microsoft lists the policy for Enterprise, Education and IoT Enterprise only.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx', 'EnableMsixSmartScreenCheck', None, eff=1, cmp='in', ok=[1])], applies={'minBuild': 26100},
    basis='VERIFIED: Policy CSP ApplicationManagement and AppxPackageManager.admx (EnableMsixSmartScreenCheck, Windows 11 24H2 and later, enabled 1 or not configured checks, 0 does not)',
    refs=[R_APPMGMTCSP])
# Sources of EXEC-BATCHLOCK, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - LockBatchFilesWhenInUse, DWORD, 0 off, 1 on. Same; the value is 0 here. [https://support.microsoft.com/help/5083631;
#   https://support.microsoft.com/help/5089570; query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('EXEC-BATCHLOCK', 'EXEC', 'A batch file cannot be changed while it runs', 'Low', ['T1059.003'],
    'The command prompt reads a batch file line by line while it runs, so another program that may write to the file can put commands into a script that runs with higher rights, after App Control has approved it. LockBatchFilesWhenInUse = 1 keeps the file locked until it ends.',
    'LockBatchFilesWhenInUse = 1', 'Off (0)', 'Low', 'Batch files that rewrite or delete themselves while they run fail.', S,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Command Processor', 'LockBatchFilesWhenInUse', 1, def_=0, eff=0)],
    applies={'minUpdate': {'date': '2026-05-26', 'builds': [{'build': 26100, 'ubr': 8328, 'kb': 'KB5083631'}, {'build': 26200, 'ubr': 8328, 'kb': 'KB5083631'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 2179, 'kb': 'KB5089570'}]}},
    basis='VERIFIED: KB5083631 (April 30, 2026) and KB5089570 (May 26, 2026, Windows 11 26H1): the key, the value name, DWORD 0 disabled, 1 enabled; the value is there as 0 on Windows 11 26H2',
    refs=[R_BATCHLOCK, 'https://support.microsoft.com/help/5089570'])
# Sources of NET-NTLMLOG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - LogEnhancedAuditEvents, on by default from 24H2. events 4020 to 4023, on unless the policy is off.
#   [https://support.microsoft.com/en-us/topic/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025-b7ead732-6fc5-46a3-a943-27a4571d9e7b]
# - Read by the package. value name and key ...\Policies\System\NTLM\Parameters. [C:\Windows\System32\msv1_0.dll (string
#   search of the file, 26300.10251)]
chk('NET-NTLMLOG', 'NET', 'Windows logs who still uses NTLM', 'Low', ['T1557.001'],
    'From Windows 11 24H2 on Windows writes an event for each NTLM sign-in with the program, the account and the reason Kerberos was not used. That list is what NTLM can be switched off with later, and it shows a relay or a hash in use. LogEnhancedAuditEvents = 0 stops it.',
    'LogEnhancedAuditEvents absent or 1', 'Not set: logged', 'Low', 'Events only, in the log Microsoft-Windows-NTLM/Operational.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters', 'LogEnhancedAuditEvents', None, eff=1, cmp='in', ok=[1])], applies={'minBuild': 26100},
    basis='VERIFIED: Overview of NTLM auditing enhancements in Windows 11, version 24H2 (on by default) and Ntlm.admx (key, value name, enabled 1, disabled 0)',
    refs=['https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025'])
# Sources of NET-IPPCERT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Four values, 1 = refuse, default ignore. same four names; errors are ignored by default.
#   [C:\Windows\PolicyDefinitions\Printing.admx/.adml]
# - was wrong in 1.34.0: Applies from 26100. IppTlsCertificatePolicy from 26100.3323 (KB5052093).
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers]
# NET-IPPCERT, finding of 1.35.0 (R-458): the policy exists from 26100.3323 (KB5052093, February 25, 2025; Policy CSP
# Printers). On an older 24H2 the four values were written, did nothing, and the check passed.
chk('NET-IPPCERT', 'NET', 'IPP printers must show a valid certificate', 'Low', ['T1557'],
    'Printing over IPPS encrypts the connection, but unless told otherwise Windows accepts any certificate, so a PC in between can pose as the printer and read what is printed.',
    'SecurityFlagsBlockUnknownCA, BlockCertWrongUsage, BlockCertCNInvalid and BlockCertDateInvalid = 1', 'Not set: certificate errors are ignored', 'High',
    'Printers with a certificate they signed themselves, which is most of them, stop printing over IPPS until they get one this PC trusts.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP', n, 1, eff=0) for n in
             ('SecurityFlagsBlockUnknownCA', 'SecurityFlagsBlockCertWrongUsage', 'SecurityFlagsBlockCertCNInvalid', 'SecurityFlagsBlockCertDateInvalid')],
    applies={'minBuild': 26100, 'minUbr': 3323},
    basis='VERIFIED: Policy CSP Printers ConfigureIppTlsCertificatePolicy (Windows 11 24H2 and later) and Printing.admx (the four value names, each 1 to block, 0 not to)',
    refs=[R_PRINTERSCSP])
# Sources of PLAT-WINRETRUST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - What the policy does. as claimed. [C:\Windows\PolicyDefinitions\en-US\VolumeEncryption.adml]
# - only partly so in 1.34.0: CVE-2026-45585 is an open way in. fixed by the June 2026 updates: 26100.8655, 26200.8655
#   (KB5094126), 28000.2269 (KB5095051); only Windows 11 24H2, 25H2 and 26H1 (x64) and Server 2025 were affected.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=cveNumber eq 'CVE-2026-45585']
# - no source found: Windows 8.1 and later. supportedOn says so, but no page says which update brought the policy; on a build
#   whose BitLocker does not know it the value does nothing. [VolumeEncryption.admx]
# PLAT-WINRETRUST, 1.35.0 (R-528): as at PLAT-BLPIN, the flaw is fixed since June 9, 2026 (KB5094126, KB5095051). The
# setting guards against the next one of its kind, and only VolumeEncryption.admx describes it.
# 1.36.0 (R-569): Windows 10 22H2 (19045.6466) does not have the policy: neither VolumeEncryption.admx nor any of its 8,104
# program files has the name. The check failed there and offered to write a value nothing reads. Decision: on Windows 10 the
# policy file of the PC tells, so an update that brings the policy brings the check.
chk('PLAT-WINRETRUST', 'PLAT', 'BitLocker does not open the drive for the recovery environment', 'Medium', ['T1006', 'T1200'],
    'With a TPM-only protector the Windows recovery environment opens the encrypted drive without the recovery key. A person with the PC in hand can use a flaw in that environment to reach the files, as CVE-2026-45585 showed on Windows 11 24H2 to 26H1 until the updates of June 2026. DisableWinRETrust = 1 makes every such access ask for the recovery key.',
    'DisableWinRETrust = 1', 'Not set: the recovery environment is trusted', 'High',
    'Startup Repair, Quick Machine Recovery, Reset this PC and a remote wipe stop at the prompt for the BitLocker recovery key. Keep that key at hand before you turn this on. A startup PIN (PLAT-BLPIN) covers the same flaw.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\FVE', 'DisableWinRETrust', 1, eff=0)],
    applies={'win10': {'policy': {'file': 'VolumeEncryption.admx', 'name': 'DisableWinRETrust'}}},
    basis='VERIFIED: VolumeEncryption.admx of Windows 11 26H2 (DisableWinRETrust, enabled 1, what it stops, and that it counts only with BitLocker or device encryption on; Windows 8.1 and later) and MSRC, CVE-2026-45585',
    refs=[R_WINRECVE, R_BITLOCKER])
# Sources of UPD-PAUSED, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Status 0/1/2. as claimed; a pause ends after 35 days.
#   [https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb]
# - Can be renewed. users can pause up to 35 days at a time, again and again.
#   [C:\Windows\PolicyDefinitions\en-US\WindowsUpdate.adml (MaxPauseDays)]
chk('UPD-PAUSED', 'UPD', 'Updates are not paused', 'Medium', ['T1190'],
    'While updates are paused, fixes for flaws that are being used right now do not arrive. A pause is one click in Settings, can be renewed, and is easily forgotten; malware and tuning scripts set it too.',
    'No pause in effect', 'Not paused', 'None', 'Read-only. Resume updates in Settings, Windows Update.', N,
    eval_='Test-PlUpdatePause',
    basis='VERIFIED: Configure Windows Update client policies (PausedQualityStatus and PausedFeatureStatus: 0 not paused, 1 paused, 2 resumed by itself); INFERENCE: a pause made in Settings ends at PauseUpdatesExpiryTime under WindowsUpdate\\UX\\Settings, a value name of the Windows Update programs',
    refs=[R_WUFB])
# Sources of AV-THREATACTIONS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Value list; 6 and 11 blocked by tamper protection; 6, 9 and 11 do not remediate. table and note of the page.
#   [https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference]
# 1.21.0: Windows 11 group 1 (docs/REVIEW.md, 1.21.0)
chk('AV-THREATACTIONS', 'AV', 'Defender default threat actions do not let threats through', 'High', ['T1685'],
    'Defender acts on what it finds by severity. Setting a severity, or one threat, to Allow (6), NoAction (9) or None (11) means Defender finds the malware and leaves it running: a quiet way to switch protection off that the Defender status still shows as on.',
    'No severity set to Allow, NoAction or None; per-threat overrides reviewed', 'Not set (0): the action the security intelligence gives', 'None',
    'Read-only. Remove the overrides with Set-MpPreference or at their source (Group Policy, Intune).', N,
    eval_='Test-PlThreatActions', applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference ThreatAction values (0 default, 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block, 11 None; 6 and 11 cannot be set while Tamper Protection is on); Policy CSP Defender ThreatSeverityDefaultAction', refs=[R_MPPREF, R_DEFCSP])
# Sources of CRED-RESTRICTDELEG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: the value that picks the mode is not documented. the ADMX names RestrictedRemoteAdministrationType: 1
#   Restricted Admin, 2 Remote Credential Guard, 3 either; Learn lists the same data; mstsc.exe holds the name.
#   [C:\Windows\PolicyDefinitions\CredSsp.admx;
#   https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard]
# - RestrictedRemoteAdministration = 1 turns the policy on, not set = not enforced. same key and value.
#   [C:\Windows\PolicyDefinitions\CredSsp.admx]
# - servers that support neither mode refuse. stated in the help text. [C:\Windows\PolicyDefinitions\en-US\CredSsp.adml]
# CRED-RESTRICTDELEG, finding of 1.35.0 (R-481): the reason given for reading only, "the value that holds the mode is not
# documented", was wrong. CredSsp.admx has it: RestrictedRemoteAdministrationType, 1 Restricted Admin, 2 Remote Credential
# Guard, 3 either. Decision: the mode is shown, and it stays read-only for the reason that does hold: every server this PC
# connects to has to support the mode, which nothing on this PC can tell, and Remote Credential Guard needs Kerberos.
chk('CRED-RESTRICTDELEG', 'CRED', 'Credentials not handed to remote servers (Restricted Admin or Remote Credential Guard required)', 'Medium', ['T1003.001', 'T1550.002', 'T1021.001'],
    'A plain Remote Desktop connection hands the reusable password and tickets to the server, so a compromised server collects the credentials of every administrator who connects. The policy makes connections use Restricted Admin or Remote Credential Guard, which keep them on this PC.',
    'Restrict delegation of credentials to remote servers enabled (RestrictedRemoteAdministration = 1)', 'Not configured: neither mode is enforced', 'Medium',
    'Connections to servers that support neither mode fail, and with Restricted Admin the session reaches network resources as the server, not as the user.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'RestrictedRemoteAdministration', 1, eff=0, readonly=True),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'RestrictedRemoteAdministrationType', 3, cmp='in', ok=[1, 2, 3], eff=None, absentStatus='Info', readonly=True)], applies=NOTHOME,
    basis='VERIFIED: Policy CSP ADMX_CredSsp RestrictedRemoteAdministration (CredentialsDelegation key; not configured: not enforced) and CredSsp.admx (RestrictedRemoteAdministrationType: 1 Restricted Admin, 2 Remote Credential Guard, 3 either)',
    refs=[R_CREDSSPCSP, R_RCG])
# Sources of NET-KERBARMOR, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableCbacAndArmor 1, default off. policy for Windows 8 and later. [C:\Windows\PolicyDefinitions\Kerberos.admx]
# - same. not requested by default. [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos]
chk('NET-KERBARMOR', 'NET', 'Kerberos client asks for claims, compound authentication and armoring', 'Low', ['T1558', 'T1557'],
    'Kerberos armoring (FAST) wraps the sign-in exchange in a protected channel, which hides it from offline password guessing (AS-REP roasting) and lets domain controllers send signed errors. Clients ask for it only when this policy is on.',
    'EnableCbacAndArmor = 1', 'Not configured: the client asks for neither', 'Low',
    'Nothing changes with domains that do not support it; domain controllers that do support it start armoring this PC\'s requests.', S,
    targets=[reg(HK_POL_SYS + r'\Kerberos\Parameters', 'EnableCbacAndArmor', 1, eff=0)], applies=DOMAIN,
    basis='VERIFIED: Policy CSP Kerberos KerberosClientSupportsClaimsCompoundArmor (EnableCbacAndArmor under Policies\\System\\Kerberos\\Parameters; disabled or not configured: the client does not request claims or armor). INFERENCE: the enabled value is DWORD 1, as in every other ADMX of that key',
    refs=[R_KERBCSP])
# Sources of PLAT-SECSVC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Numbers 1 to 7. both tables.
#   [https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity]
chk('PLAT-SECSVC', 'PLAT', 'Configured VBS security services are running', 'Medium', ['T1068', 'T1014', 'T1542'],
    'A service of virtualization-based security that is configured but not running (System Guard Secure Launch, SMM firmware measurement, kernel-mode stack protection, hypervisor-enforced paging translation) protects nothing, and the policy that asked for it still reads as compliant. Firmware, missing hardware support or an incompatible driver are the usual reasons.',
    'Every service from 3 to 7 in SecurityServicesConfigured is also in SecurityServicesRunning (Credential Guard and memory integrity have checks of their own)', 'None configured on most PCs', 'None',
    'Read-only. Windows Security > Device security > Core isolation, and the System Information page (msinfo32), say why a service is not running.', N,
    eval_='Test-PlSecurityServices',
    basis='VERIFIED: Enable memory integrity (Win32_DeviceGuard SecurityServicesConfigured and SecurityServicesRunning: 1 Credential Guard, 2 memory integrity, 3 System Guard Secure Launch, 4 SMM firmware measurement, 5 kernel-mode hardware-enforced stack protection, 6 the same in audit mode, 7 hypervisor-enforced paging translation)',
    refs=[R_HVCI, R_SYSGUARD])
WSL_POL = r'HKLM\SOFTWARE\Policies\WSL'
# EXEC-WSLLEGACY, finding of 1.35.0 (R-475): the check asked for WSL from the Store and said that the WSL of Windows reads no
# policy. Microsoft describes AllowInboxWSL = 0 as switching off exactly that one (Intune settings for WSL), so the check did
# not apply where it matters most. INFERENCE: that the WSL of Windows obeys; the feature was not at hand to look into.
NO_WSL = 'The Windows Subsystem for Linux is not installed on this PC, neither from the Microsoft Store nor as a Windows feature.'
NO_WSLSTORE = 'WSL from the Microsoft Store is not installed on this PC; the WSL that is part of Windows does not read these policies.'
# Sources of EXEC-WSLKERNEL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DWORD 1 allowed, 0 disabled; Microsoft recommends disabled; Store WSL only. Same.
#   [https://learn.microsoft.com/en-us/windows/wsl/intune]
# - Not configured = allowed. The reader treats a missing value as allowed, so this can become VERIFIED.
#   [https://raw.githubusercontent.com/microsoft/WSL/master/src/windows/inc/wslpolicies.h]
chk('EXEC-WSLKERNEL', 'EXEC', 'WSL users cannot load their own kernel or debug the WSL virtual machine', 'Low', ['T1202', 'T1564.006'],
    'WSL 2 runs a Linux kernel in a virtual machine. A user who can name their own kernel or kernel command line in .wslconfig, or open the debug shell, can run code beside every Linux distribution with nothing on the Windows side seeing it.',
    'AllowKernelUserSetting, AllowKernelCommandLineUserSetting, AllowKernelDebugUserSetting and AllowDebugShell = 0', 'Not configured: allowed', 'Low',
    'Users cannot use a custom kernel or kernel options from .wslconfig or the WSL debug shell. The settings apply to WSL from the Microsoft Store only.', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowKernelUserSetting', 'AllowKernelCommandLineUserSetting', 'AllowKernelDebugUserSetting', 'AllowDebugShell')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX (HKLM\\SOFTWARE\\Policies\\WSL, DWORD 1 allowed, 0 disabled) and Intune settings for WSL (Microsoft recommends Disabled; applies only to Store WSL). INFERENCE: not configured is allowed, as WSL behaves without the policy; Store WSL is found by Program Files\\WSL\\wsl.exe or its package',
    refs=[R_WSLPOL, R_WSLADMX])
# Sources of EXEC-WSLLEGACY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Both values are read by WSL from the Store only. The sentence "only applies to Store WSL" stands at
#   other policies, not at AllowWSL, AllowInboxWSL and AllowWSL1. AllowInboxWSL = 0 is described as disabling the WSL that is
#   part of Windows. [https://learn.microsoft.com/en-us/windows/wsl/intune;
#   https://raw.githubusercontent.com/microsoft/WSL/master/intune/en-US/WSL.adml]
# - no source found: Store WSL reads AllowInboxWSL. They hold AllowWSL1, not AllowInboxWSL; that name is only in the header.
#   [binaries of Store WSL 3.0.5.0 on the test PC;
#   https://raw.githubusercontent.com/microsoft/WSL/master/src/windows/inc/wslpolicies.h]
# - no source found: The WSL that is part of Windows reads AllowInboxWSL. That feature is not installed here, so its reader
#   was not examined.
# - 1 allowed, 0 disabled, disabled recommended. Same. [https://learn.microsoft.com/en-us/windows/wsl/intune]
chk('EXEC-WSLLEGACY', 'EXEC', 'Only WSL from the Microsoft Store runs, and only WSL 2', 'Low', ['T1202', 'T1564.006'],
    'WSL 1 runs Linux programs as Windows processes through a translation layer, which security tools see less well than the virtual machine of WSL 2. The WSL that is part of Windows is the old one, without the updates of the Store version and without its other policies.',
    'AllowWSL1 = 0, AllowInboxWSL = 0', 'Not configured: both allowed', 'Low',
    'Distributions set to WSL 1 do not start until they are converted with wsl --set-version <name> 2. The WSL that is part of Windows does not start; WSL from the Microsoft Store does.', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowWSL1', 'AllowInboxWSL')],
    applies={'requiresFn': 'Test-PlWslAny', 'requiresText': NO_WSL},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL1 and AllowInboxWSL, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled). INFERENCE: not configured is allowed, as WSL behaves without the policy; the WSL of Windows obeys AllowInboxWSL',
    refs=[R_WSLPOL, R_WSLADMX])
# Sources of EXEC-WSLCONFIG, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - The four values, 1 allowed, 0 disabled. Same. [https://learn.microsoft.com/en-us/windows/wsl/intune;
#   https://raw.githubusercontent.com/microsoft/WSL/master/intune/WSL.admx]
# - Not configured = allowed. Same; can become VERIFIED.
#   [https://raw.githubusercontent.com/microsoft/WSL/master/src/windows/inc/wslpolicies.h]
chk('EXEC-WSLCONFIG', 'EXEC', 'WSL users cannot change the networking, firewall, nesting or system distribution of WSL', 'Low', ['T1202', 'T1564.006'],
    'In .wslconfig a user can change how WSL reaches the network, turn the Hyper-V firewall for WSL off, run virtual machines inside WSL, or replace the system distribution that WSL runs beside each Linux distribution.',
    'AllowNetworkingModeUserSetting, AllowFirewallUserSetting, AllowNestedVirtualization and AllowSystemDistroUserSetting = 0', 'Not configured: allowed', 'Low',
    'WSL ignores these .wslconfig settings: it keeps its default networking, firewall and system distribution, and nothing can run virtual machines inside WSL (Docker or Android emulators that need it).', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowNetworkingModeUserSetting', 'AllowFirewallUserSetting', 'AllowNestedVirtualization', 'AllowSystemDistroUserSetting')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (the four user-setting policies, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled). INFERENCE: not configured is allowed',
    refs=[R_WSLPOL, R_WSLADMX])
SANDBOX_2024_09 = {'date': '2024-09-24', 'builds': [{'build': b, 'ubr': 4950, 'kb': 'KB5043131'} for b in (19041, 19042, 19043, 19044, 19045)]}
# Sources of EXEC-SANDBOXVGPU, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 not allowed, 1 allowed, default 1. Same; Pro, Enterprise, Education, IoT Enterprise.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox]
# - was wrong in 1.34.0: Windows 11 21H2 and later. Also lists Windows 10 2004, 20H2 and 21H1 from UBR 4950.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox]
# EXEC-SANDBOXVGPU, 1.35.0 (R-528): the Policy CSP also lists Windows 10 2004, 20H2 and 21H1 from revision 4950
# (WindowsSandbox, Microsoft Learn). None of them is supported any more, and 22H2 is not named, so the check stays
# with Windows 11.
# 1.36.0 (R-568), read on a PC with Windows 10 22H2 (19045.6466): WindowsSandbox.admx has AllowVGPU, and so has madrid.dll,
# the program of Windows Sandbox in the component store. The component of the policy file is 19041.4957, the update of
# September 24, 2024 (KB5043131); 2004 to 22H2 share their files and revisions. Decision: the check is for them too.
chk('EXEC-SANDBOXVGPU', 'EXEC', 'Windows Sandbox does not share the graphics card', 'Low', ['T1611'],
    'With virtualized GPU the sandbox renders through the GPU driver of the host, which is code running on the host that the sandbox can reach. Without it the sandbox renders in software and cannot touch the host GPU.',
    'AllowVGPU = 0', 'Not configured: allowed (1)', 'Low', 'Graphics in Windows Sandbox are slower; 3D programs may not run in it.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Sandbox', 'AllowVGPU', 0, eff=1)], applies={'notFamilies': ['Home'], 'minBuild': 22000, 'win10': {'minBuild': 19041, 'minUpdate': SANDBOX_2024_09}},
    basis='VERIFIED: Policy CSP WindowsSandbox AllowVGPU (0 not allowed, 1 allowed, default 1; Pro, Enterprise, Education; Windows 11 21H2 and later, Windows 10 2004 and later from revision 4950) and WindowsSandbox.admx of Windows 10 22H2', refs=[R_SANDBOXCSP])
# Sources of NET-RPCEPAUTH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - EnableAuthEpResolution 1, default off, restart, NT4. all four points in the policy text.
#   [C:\Windows\PolicyDefinitions\RPC.admx/.adml]
chk('NET-RPCEPAUTH', 'NET', 'RPC clients authenticate to the endpoint mapper', 'Low', ['T1046'],
    'Without it, RPC clients query the endpoint mapper anonymously even when the call carries credentials, which leaves room for anonymous RPC interface discovery.',
    'EnableAuthEpResolution = 1', 'Disabled', 'Low', 'Windows NT4 endpoint mappers cannot handle it. Restart required.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc', 'EnableAuthEpResolution', 1, eff=0)], reboot=True,
    basis='VERIFIED: Policy CSP RemoteProcedureCall RPCEndpointMapperClientAuthentication (key, value, default disabled, restart)', refs=[R_RPCCSP])
R_SVCGUIDE = 'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'
# Sources of NET-SSDP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Both Manual, may be disabled. SSDPSRV and upnphost: Manual, OK to disable.
#   [https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server]
# - State. SSDPSRV Manual and running, upnphost Manual and stopped. [query on the test PC (Windows 11 Enterprise 26H2,
#   26300.10251)]
chk('NET-SSDP', 'NET', 'SSDP Discovery and UPnP Device Host off', 'Low', ['T1046', 'T1210'],
    'SSDP Discovery listens on UDP port 1900 for devices that announce themselves on the local network, and UPnP Device Host lets the PC host such devices. Most PCs need neither, and Microsoft rates both safe to disable.',
    'SSDPSRV and upnphost Disabled', 'Manual: started when a program asks', 'Low',
    'The PC no longer finds UPnP and DLNA devices on the network itself, such as media renderers and some network printers and cameras, and cannot host UPnP devices.', S,
    targets=[svc('SSDPSRV', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual'), svc('upnphost', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')],
    basis='VERIFIED: Microsoft guidance on disabling system services (SSDPSRV and upnphost: Manual, OK to disable; Windows Server 2016 with Desktop Experience, and the default from Windows Server 2019)', refs=[R_SVCGUIDE])
# Sources of NET-TEREDO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Teredo_State values. strings Default, Disabled, Client, Enterprise Client; not configured: the local host settings are
#   used. [C:\Windows\PolicyDefinitions\TCPIP.admx]
# - was wrong in 1.34.0: Default: client where no domain controller is reachable. Teredo is off by default since Windows 10
#   1803. [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features]
# - was wrong in 1.34.0: same. Teredo is disabled by default after the upgrade to 1803.
#   [https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/directaccess-clients-teredo-tunneling-not-connect-after-upgrade]
# - was wrong in 1.34.0: State without a policy. no v6Transition key; Get-NetTeredoConfiguration Type Default, netsh interface
#   teredo show state: Type disabled, State offline. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# NET-TEREDO, finding of 1.35.0 (R-444): Teredo is off by default since Windows 10 1803 (Microsoft Learn, "Deprecated
# features"), so the check failed on every normal PC. Proof on 26H2 with nothing set: netsh says "Type: disabled, State:
# offline". A program or netsh can turn it on without the policy; that is iphlpsvc\Teredo, Type (found by comparing the
# registry around "netsh interface teredo set state type=disabled", which wrote 4).
# Decision: from 17134 on not set, or a policy of "Default", passes unless that local value names a client. The policy is
# still what hardening writes, as it holds against programs that switch Teredo on.
chk('NET-TEREDO', 'NET', 'Teredo tunnelling off', 'Low', ['T1572'],
    'Teredo carries IPv6 inside UDP over IPv4, through NAT, so a PC behind a router can be reached over IPv6 from the internet past a network firewall that does not look inside the tunnel.',
    'Teredo off: Teredo_State = Disabled, or its default since Windows 10 1803', 'Not set: off since Windows 10 1803; before, a client where no domain controller is reachable', 'Low',
    'IPv6 over Teredo stops; a PC with native IPv6, or none, is not affected. Peer-to-peer programs and games that relied on Teredo may connect less well.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition', 'Teredo_State', 'Disabled', type='String', eff='Default', cmp='in', ok=['Disabled'], unsetFn='Get-PlTeredoLocal',
                 effRules=[{'minBuild': 17134, 'eff': 'Disabled'}], recRules=[{'minBuild': 17134, 'rec': 'Disabled', 'ok': ['Disabled', 'Default']}])],
    basis='VERIFIED: TCPIP.admx of Windows (policy Teredo_State, key Software\\Policies\\Microsoft\\Windows\\TCPIP\\v6Transition, string Default, Disabled, Client or Enterprise Client) and Policy CSP ADMX_TCPIP; off by default since Windows 10 1803 (Deprecated features, Microsoft Learn); INFERENCE: iphlpsvc\\Teredo Type 4 is off, seen on Windows 11 26H2',
    refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-tcpip', 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'])
# Sources of CRED-NETCREDS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DisableDomainCreds = 1, default off, restart needed. same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication
#   ; C:\Windows\INF\defltbase.inf line 90]
# - no source found: passwords of websites are covered. speaks of credentials for network and domain authentication and of
#   Microsoft accounts, not of websites. [same page]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1555/004/]
# CRED-NETCREDS, 1.35.0 (R-528): no source says that passwords of websites are covered: the policy speaks of network
# and domain authentication and of Microsoft accounts.
chk('CRED-NETCREDS', 'CRED', 'Credential Manager does not store network passwords', 'Medium', ['T1555.004'],
    'Passwords saved in Credential Manager for shares and Microsoft accounts can be read back by malware running as the user.',
    'DisableDomainCreds = 1', 'Disabled', 'Medium',
    'Scheduled tasks that run with a stored password and some backup tools can stop working (reported by CIS). Restart required.', N,
    targets=[reg(HK_LSA, 'DisableDomainCreds', 1, eff=0)], reboot=True,
    basis='VERIFIED: Network access: Do not allow storage of passwords and credentials for network authentication (effective default Disabled)', refs=[R_DOMAINCREDS])
# Sources of ACCT-SECQUESTIONS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 switches them off, from 1903. Same. [C:\Windows\PolicyDefinitions\CredUI.admx;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credui]
chk('ACCT-SECQUESTIONS', 'ACCT', 'Local accounts cannot use security questions', 'Low', ['T1078.003'],
    'Security question answers are often guessable or found online, and they reset a local account password at the sign-in screen without the old password.',
    'NoLocalPasswordResetQuestions = 1', 'Security questions allowed', 'Low',
    'A Microsoft Q&A report links this policy to an error in Windows setup (OOBE) on sysprepped images; set it back to Default before running sysprep.', S,
    targets=[reg(HK_SYSPOL, 'NoLocalPasswordResetQuestions', 1, eff=0)], applies={'minBuild': 18362},
    basis='VERIFIED: Policy CSP ADMX_CredUI NoLocalPasswordResetQuestions (Windows 10 1903 and later)', refs=[R_CREDUI])
# Sources of ACCT-NETSELECTUI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 1 hides the network choice at sign-in. Same.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon]
chk('ACCT-NETSELECTUI', 'ACCT', 'Network selection hidden on the sign-in screen', 'Low', ['T1557', 'T1200'],
    'At the lock screen anyone can connect the PC to a different Wi-Fi network, for example one the attacker controls, without signing in.',
    'DontDisplayNetworkSelectionUI = 1', 'Network icon shown', 'Low', 'Users connect to Wi-Fi after signing in.', S,
    targets=[reg(HK_SYSPOL, 'DontDisplayNetworkSelectionUI', 1, eff=0)],
    basis='VERIFIED: Policy CSP WindowsLogon DontDisplayNetworkSelectionUI', refs=[R_WINLOGONCSP])
# Sources of DATA-CLIPSYNC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowCrossDeviceClipboard 0, default 1, 1809, at once. 17763 and later, default 1.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy]
# - Takes effect at once. policy change is effective immediately. [C:\Windows\PolicyDefinitions\OSPolicy.adml]
chk('DATA-CLIPSYNC', 'DATA', 'Clipboard sync across devices off', 'Low', ['T1115'],
    'Cloud clipboard copies whatever is copied, passwords and keys included, to Microsoft\'s cloud and to the user\'s other signed-in devices.',
    'AllowCrossDeviceClipboard = 0', 'Allowed (users opt in under Settings > System > Clipboard)', 'Low', 'Users who rely on it lose clipboard sync to their other devices.', S,
    targets=[reg(HK_SYSPOL, 'AllowCrossDeviceClipboard', 0, eff=1)], toggle='Clipboard sync across devices off', applies={'minBuild': 17763},
    basis='VERIFIED: Policy CSP Privacy AllowCrossDeviceClipboard (registry mapping, default allowed; Windows 10 1809 and later)', refs=[R_PRIVACYCSP])
# Sources of FW-PUBLICSHIELD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowInboundRules = False ignores the firewall rules; default True. Same.
#   [https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile]
# - only partly so in 1.34.0: Nothing can connect in. All inbound traffic then follows DefaultInboundAction. Shields up exists
#   only when that is Block. [https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile]
# FW-PUBLICSHIELD, finding of 1.35.0 (R-443): AllowInboundRules = False makes the firewall ignore its rules, and what comes
# in is then decided by DefaultInboundAction alone (Set-NetFirewallProfile, Microsoft Learn). With Allow there, or with
# the profile off, everything came in, block rules were ignored as well, and the check passed.
# Decision: the check wants all three on the Public profile. FW-ENABLED and FW-INBOUND want the same two values, so no plan
# can hold two answers for one setting.
chk('FW-PUBLICSHIELD', 'FW', 'Public networks block all inbound connections (shields up)', 'Medium', ['T1021', 'T1210', 'T1046'],
    'On hotel, airport and cafe networks every inbound allow rule is a service other people on that network can reach. Ignoring the rules on the Public profile closes all of them while leaving home and work networks alone.',
    'Public profile: AllowInboundRules = False, DefaultInboundAction = Block, firewall on', 'True (inbound allow rules apply), Block, on', 'Medium',
    'On networks marked Public, nothing can connect in: Remote Desktop, file sharing, casting and local servers stop accepting connections.', N,
    targets=[fw('Public', 'AllowInboundRules', 'False', cmp='in', ok=['False']), fw('Public', 'DefaultInboundAction', 'Block', cmp='in', ok=['Block']),
             fw('Public', 'Enabled', 'True', cmp='in', ok=['True'])], applies=WINFW, toggle='Block all inbound connections on public networks',
    basis='VERIFIED: Set-NetFirewallProfile AllowInboundRules (False ignores the firewall rules) and DefaultInboundAction (what happens to traffic no rule decides)', refs=[R_FWPROFILE, R_FW])
# Sources of PLAT-BLPIN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Types 4 and 6. TPM And PIN; TPM And PIN And Startup Key.
#   [https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectortype-win32-encryptablevolume]
# - TPM+PIN not affected by CVE-2026-45585. FAQ of the CVE.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2026-45585]
# - only partly so in 1.34.0: The flaw opened TPM-only drives. only Windows 11 24H2/25H2/26H1; fixed in June 2026.
#   [https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct?$filter=cveNumber eq 'CVE-2026-45585']
# PLAT-BLPIN, 1.35.0 (R-528): the flaw is fixed: 26100.8655 and 26200.8655 (KB5094126) and 28000.2269 (KB5095051),
# June 9, 2026; only Windows 11 24H2, 25H2 and 26H1 had it (affected products of CVE-2026-45585, MSRC). A PIN holds
# against the next one.
chk('PLAT-BLPIN', 'PLAT', 'BitLocker asks for a PIN before Windows starts (TPM+PIN)', 'Medium', ['T1006', 'T1200'],
    'With a TPM-only protector the disk unlocks by itself at power-on, so a stolen laptop is exposed to DMA, bus sniffing and memory attacks against a running or sleeping system. A startup PIN keeps the key locked until the user types it. It also holds against the way through the recovery environment that was made public in 2026 (CVE-2026-45585), which opened TPM-only drives of Windows 11 24H2 to 26H1 until the updates of June 2026.',
    'OS drive has a TPM And PIN (or TPM And PIN And Startup Key) protector', 'TPM only', 'None',
    'Read-only. A PIN is typed at every start, which also holds unattended restarts; allow it with the "Require additional authentication at startup" policy, then run manage-bde -protectors -add C: -TPMAndPIN.', N,
    eval_='Test-PlBitLockerPin', admin=True,
    basis='VERIFIED: BitLocker countermeasures (preboot authentication) and Win32_EncryptableVolume GetKeyProtectors (types 4 and 6); MSRC, CVE-2026-45585 (TPM+PIN is not affected)', refs=[R_BLCOUNTER, R_BLKEYPROT, R_WINRECVE])
R_AMTSA = 'https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00075.html'
R_AMTGUIDE = 'https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf'
# Sources of PLAT-AMT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Unprovision first; sc config LMS start=disabled; ports 16992-16995, 623, 664; can be turned on again. read in the excerpt
#   the search engine shows, not in the PDF itself.
#   [https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf]
# - no source found: LMS installed as Automatic; device name. stays INFERENCE.
chk('PLAT-AMT', 'PLAT', 'Intel AMT local management service (LMS) off', 'Medium', ['T1068', 'T1219', 'T1542.002'],
    'Intel AMT on vPro PCs is a remote management channel in the firmware that works below Windows, out of sight of antivirus and Windows logging. LMS lets programs on the PC reach it; through LMS the flaws of INTEL-SA-00075 let a local user without rights provision AMT features and gain privileges through them. Intel tells owners to unprovision AMT, then disable LMS and confirm that nothing listens on the AMT ports.',
    'LMS Disabled and stopped, nothing listening on the Intel AMT ports (16992 to 16995, 623, 664); AMT unprovisioned first where it is provisioned',
    'Installed with the Intel Management Engine software: Automatic, running', 'Low',
    'Programs on this PC that manage AMT through LMS stop working, such as Intel SCS (ACUConfig) and vPro management agents. Unprovision a provisioned AMT before applying this: the unprovisioning tools need LMS. An Intel software or driver update can install or enable LMS again.', S,
    targets=[svc('LMS', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Automatic')], runtimeFn='Get-PlAmtRuntime',
    applies={'requiresFn': 'Test-PlIntelAmtPresent', 'requiresText': 'This PC has no Intel Management Engine Interface device, no LMS service and nothing listening on the Intel AMT ports, so Windows cannot reach Intel AMT here (AMD PCs, virtual machines, Intel PCs without the Management Engine software).'},
    basis='VERIFIED: Intel INTEL-SA-00075 mitigation guide (unprovision first, then sc config LMS start=disabled; LMS listens on 16992 to 16995, 623 and 664 and passes the traffic to the firmware through the MEI driver; confirm with netstat that nothing listens on those ports; reinstalling the Intel software can bring LMS back); INFERENCE: LMS installed as Automatic, and the device name Intel(R) Management Engine Interface',
    refs=[R_AMTSA, R_AMTGUIDE])
# Sources of EXEC-WMIC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - On by default on 22H2, off on 23H2 and 24H2, removed on the upgrade to 25H2. Same.
#   [https://support.microsoft.com/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows]
# - only partly so in 1.34.0: Removed from 24H2 and 25H2 with the update of August 2026. It is the preview update of August
#   2026; 26H1 follows with the preview update of September 2026.
#   [https://support.microsoft.com/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows]
# - only partly so in 1.34.0: 23H2: not installed by default. The deprecated features page says preinstalled on 23H2; the two
#   Microsoft pages conflict. [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features]
# - Capability WMIC~~~~. Listed from 22H2; the INFERENCE can go.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/features-on-demand-non-language-fod]
# EXEC-WMIC, 1.35.0 (R-528): it was the preview update of August 2026 that removed it from 24H2 and 25H2, and that of
# September 2026 from 26H1 (WMIC removal from Windows, Microsoft Support). For 23H2 two pages disagree: that one says
# not installed by default, the list of deprecated features says preinstalled.
chk('EXEC-WMIC', 'EXEC', 'WMIC command-line tool removed', 'Low', ['T1047'],
    'wmic.exe starts processes, queries and changes the system locally and on other PCs, and is one of the most used built-in tools in intrusions. Microsoft has deprecated it and removed it from current Windows 11.',
    'WMIC capability not installed', 'Part of Windows 10 and of Windows 11 21H2; a feature on demand on 22H2 (installed) and 23H2 and 24H2 (not installed by default; for 23H2 the pages of Microsoft disagree); removed on the upgrade to 25H2, from 24H2 and 25H2 with the preview update of August 2026 and from 26H1 with that of September 2026', 'Low',
    'Scripts and management tools that call wmic.exe fail; PowerShell (Get-CimInstance) does the same work.', N,
    targets=[feat('WMIC~~~~')], admin=True,
    applies={'minBuild': 22621, 'why': 'On this release wmic.exe is part of Windows and cannot be removed; block it with App Control or AppLocker, or watch for it with process auditing (LOG-AUD-TRACKING and LOG-CMDLINE).'},
    basis='VERIFIED: Windows deprecated features list (WMIC deprecated, removed and no longer offered as a feature on demand on Windows 11 24H2 and later); WMIC removal from Windows (support.microsoft.com, September 2025: a feature on demand from 22H2, disabled by default from 23H2, removed on the upgrade to 25H2 and with the August 2026 update); INFERENCE: capability name',
    refs=['https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features',
          'https://support.microsoft.com/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows'])
# Sources of EXEC-VBSCRIPT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Phases and default state on 24H2. Same.
#   [https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-timelines-and-next-steps/4148301]
chk('EXEC-VBSCRIPT', 'EXEC', 'VBScript feature on demand removed', 'Medium', ['T1059.005', 'T1204.002'],
    'VBScript (vbscript.dll) runs .vbs droppers and legacy web and HTA content. Since Windows 11 24H2 it is an optional feature on demand that Microsoft is phasing out.',
    'VBSCRIPT capability not installed', 'Installed (Phase 1, until around 2027)', 'Medium',
    'Installers with VBScript custom actions, .vbs logon scripts and Office VBA projects that reference VBScript can fail. Adding it back downloads it from Windows Update.', N,
    targets=[feat('VBSCRIPT~~~~')], admin=True,
    applies={'minBuild': 26100, 'why': 'On this release VBScript is part of Windows and cannot be removed; block wscript.exe and cscript.exe with App Control or AppLocker, or watch for them with process auditing (LOG-AUD-TRACKING and LOG-CMDLINE).'},
    basis='VERIFIED: VBScript deprecation timelines (feature on demand, pre-installed and on by default in every Windows 11 24H2, off by default around 2027, then removed; custom action and VBA impact) and Remove-WindowsCapability; INFERENCE: before 24H2 VBScript is part of Windows (the deprecation notice of October 2023 says it becomes a feature on demand in future releases)',
    refs=[R_VBSDEP, R_CAPREMOVE])

# Sources of UPD-EOLSOFT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Mixed Reality Portal 2023-12-31. December 2023 is the announcement. Updates go on through November
#   2026 on Windows 11 23H2; none after that. [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features]
# - only partly so in 1.34.0: Cortana 2023-06-30. June 2023 is the entry in the deprecated list; the page now says retired in
#   spring 2023 (an older wording said August 2023).
#   [https://support.microsoft.com/en-au/topic/end-of-support-for-cortana-in-windows-d025b39f-ee5b-4836-a954-0ab646ee1efa]
# - .NET 1.0 to 10. every date agrees. [https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-and-net-core]
# - no source found: .NET 11 2028-11-14. no end date is given yet; dotnet.microsoft.com could not be reached from the test PC.
#   [https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-and-net-core]
# - Office/Visio/Project 2010, 2013, 2016, 2019, 2021. agree.
#   [https://learn.microsoft.com/en-us/lifecycle/products/microsoft-office-2010 (2013, 2016, 2019) ; office-ltsc-2021 ;
#   visio-2021 ; project-2021]
# - Silverlight 2021-10-12, Python 2 2020-01-01. agree. [https://learn.microsoft.com/en-us/lifecycle/products/silverlight-5 ;
#   https://www.python.org/doc/sunset-python-2/]
# - Paint 3D, 3D Viewer, 3D Builder, Maps. removed from the Store on 2024-11-04, 2026-07-01, July 2024, July 2025.
#   [https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features ;
#   https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features-resources]
# - Mail and Calendar 2024-12-31. seen in the search excerpt.
#   [https://support.microsoft.com/en-us/outlook/outlook-for-windows-the-future-of-mail-calendar-and-people-on-windows-11]
# - no source found: Skype 2025-05-05, Shockwave 2019-04-09, Flash, QuickTime. not checked against a publisher page in this
#   pass.
chk('UPD-EOLSOFT', 'UPD', 'No installed software past its end of support', 'Medium', ['T1203', 'T1190'],
    'Software that its publisher no longer patches keeps every flaw found after that day: a browser plug-in, a runtime, an Office suite or a retired Store app. Removing it, or moving to a supported version, closes them all at once.',
    'No findings', 'n/a', 'None',
    'Read-only. The Running & Persistence tab lists each product with the day its updates ended. A Store app can be removed there; a program is uninstalled in Windows Settings.', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='VERIFIED: end-of-support dates from the publisher pages listed in docs/RESEARCH-1.5.md (Microsoft .NET and Office, Adobe Flash Player, Silverlight, CISA TA16-105A for QuickTime, the Windows deprecated features list); INFERENCE: the names installed programs and packages carry',
    refs=['https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core', 'https://support.microsoft.com/KB/5002369',
          'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features', 'https://us-cert.cisa.gov/ncas/alerts/TA16-105A'])
# Sources of EXEC-STOREAPPS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Signature kinds None, Developer, Enterprise, Store, System. Same five values.
#   [Windows.ApplicationModel.PackageSignatureKind on the test PC]
# - Signed packages offered outside the Store were abused. Several groups spread signed malicious MSIX packages through web
#   pages. [search extract of
#   https://www.microsoft.com/en-us/security/blog/2023/12/28/financially-motivated-threat-actors-misusing-app-installer/]
chk('EXEC-STOREAPPS', 'EXEC', 'Store apps come from the Store, Windows or a known publisher', 'Medium', ['T1204.002', 'T1553.002'],
    'An app package can be installed from outside the Microsoft Store when it is signed, and registered from a plain folder in developer mode. Signed packages offered on look-alike download pages have been used to install loaders and ransomware.',
    'No findings', 'n/a', 'None',
    'Read-only. The Running & Persistence tab lists every package with how it was signed; an app can be removed there (this cannot be undone from the journal).', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: the signature kind Windows records for a package (Store, System, Enterprise, Developer, None) and developer-mode registration as the signal; the reported abuse of signed packages offered outside the Store is described by Microsoft Threat Intelligence (December 2023), not read again for this version' '. VERIFIED (1.35.0): Signed packages offered outside the Store were abused: Several groups spread signed malicious MSIX packages through web pages',
    refs=['https://www.microsoft.com/en-us/security/blog/2023/12/28/financially-motivated-threat-actors-misusing-app-installer/'])

# ---- 1.20: settings and detections of the Windows 10 lists that Palisade did not read (docs/RESEARCH-1.20.md, section 11)
HK_LMS = r'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
R_SECOPT = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/'
R_STIG10 = 'https://public.cyber.mil/stigs/downloads/'
R_CIS10 = 'https://www.cisecurity.org/benchmark/microsoft_windows_desktop'
R_PSGP = 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings'
R_WERDUMP = 'https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps'
R_RCG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard'
R_T1003 = 'https://attack.mitre.org/techniques/T1003/001/'
R_T1550 = 'https://attack.mitre.org/techniques/T1550/002/'
R_IEFAQ = 'https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge'
R_FECSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-fileexplorer'

# Sources of NET-SMBSPN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 off, 1 if provided, 2 required; default 0. same; a wrong name is refused; no restart.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-server-spn-target-name-validation-level]
# - Read by srv2.sys. SmbServerNameHardeningLevel. [C:\Windows\System32\drivers\srv2.sys (string search of the file,
#   26300.10251)]
chk('NET-SMBSPN', 'NET', 'SMB server checks the name clients authenticate to (SPN validation)', 'Low', ['T1557.001'],
    'An SMB relay forwards the authentication a client sent to another server. When this PC checks the service name inside that authentication against its own names, a session relayed from elsewhere is refused.',
    'SMBServerNameHardeningLevel = 1 (when the client provides one) or 2 (required)', 'Off (0)', 'Low',
    'Clients that reach this PC under a name it does not know (an alias or a DNS name of a load balancer) are refused; level 2 also refuses clients that send no name.', S,
    targets=[reg(HK_LMS, 'SMBServerNameHardeningLevel', 1, eff=0, cmp='ge')],
    basis='VERIFIED: security policy reference "Microsoft network server: Server SPN target name validation level"; INFERENCE: CIS Windows 10 22H2 2.3.9.5 and DISA STIG as transcribed by HardeningKitty',
    refs=[R_SECOPT + 'microsoft-network-server-server-spn-target-name-validation-level', R_CIS10])
# Sources of NET-NULLPIPES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Empty by default. [2006] default None. [C:\Windows\System32\wsecedit.dll (string table, policy explanations)]
# - Value here. NullSessionPipes empty. [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('NET-NULLPIPES', 'NET', 'No named pipes open to anonymous users', 'Medium', ['T1135', 'T1087.001', 'T1210'],
    'Each pipe named here can be opened over SMB without signing in, which gives anonymous callers a way into the service behind it. A Windows 10 or 11 workstation lists none.',
    'NullSessionPipes empty', 'Empty', 'Low', 'A program that relies on anonymous access to its pipe (rare on a workstation) is refused.', E,
    targets=[reg(HK_LMS, 'NullSessionPipes', None, type='MultiString', cmp='empty')],
    basis='VERIFIED: security policy reference "Network access: Named Pipes that can be accessed anonymously"; INFERENCE: empty on Windows 10 22H2 Pro (seen on the test PC)',
    refs=[R_SECOPT + 'network-access-named-pipes-that-can-be-accessed-anonymously', R_CIS10])
# Sources of NET-FORCEGUEST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 = Classic. 0 Classic, 1 Guest only. [C:\Windows\INF\sceregvl.inf]
# - Default Classic. effective default of clients; no restart; domain accounts not affected.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-sharing-and-security-model-for-local-accounts]
chk('NET-FORCEGUEST', 'NET', 'Network logons with local accounts keep their identity (Classic model)', 'Medium', ['T1078.001', 'T1021.002'],
    'With "Guest only" every network logon with a local account is mapped to the Guest account. Permissions can then no longer tell users apart, and whatever Guest may read is open to every caller.',
    'ForceGuest = 0 (Classic: local users authenticate as themselves)', 'Classic (0)', 'Low', 'No expected breakage: Classic is the Windows default.', E,
    targets=[reg(HK_LSA, 'ForceGuest', 0, eff=0)],
    basis='VERIFIED: security policy reference "Network access: Sharing and security model for local accounts"; INFERENCE: CIS Windows 10 22H2 2.3.10.12',
    refs=[R_SECOPT + 'network-access-sharing-and-security-model-for-local-accounts', R_CIS10])
# Sources of CRED-PKU2U, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowOnlineID, on by default on clients from 1607; Entra and clustering need it. same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities]
# - no source found: PCs in a workgroup notice nothing. says that peers stop using online identities with each other. [same
#   page]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1550/ ; https://attack.mitre.org/techniques/T1021/]
# CRED-PKU2U, 1.35.0 (R-528): "workgroup PCs notice nothing" had no source: PCs in a workgroup that share files under
# a Microsoft account may use it between each other (the security policy reference speaks of peers). Remote Desktop
# from this PC reads the value too (mstscax.dll).
chk('CRED-PKU2U', 'CRED', 'PKU2U does not accept online identities', 'Low', ['T1550', 'T1021'],
    'PKU2U lets another PC authenticate to this one with an online identity instead of an account this PC or its domain knows. Turning it off removes that path where nothing uses it.',
    'AllowOnlineID = 0', 'Not configured (allowed)', 'Medium',
    'Microsoft recommends leaving it on where Microsoft Entra ID is used: connections to Entra-joined PCs (Remote Desktop included) and failover clustering stop working. PCs only in a domain notice nothing; PCs in a workgroup that share files under a Microsoft account may have to sign in with a local account.', S,
    targets=[reg(HK_LSA + r'\pku2u', 'AllowOnlineID', 0, eff=1)],
    basis='VERIFIED: security policy reference "Network security: Allow PKU2U authentication requests to this computer to use online identities" (on by default on clients from Windows 10 1607); INFERENCE: DISA Windows 10 STIG V-63767 and CIS 2.3.11.3',
    refs=[R_SECOPT + 'network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities', R_STIG10])
# Sources of ACCT-CAD, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - 0 required, 1 not required. Same.
#   [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-do-not-require-ctrl-alt-del]
# - no source found: A domain PC requires it by default. The CSP says not required, on domain PCs too since Windows 8; the
#   older page says required. They conflict.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions against
#   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-do-not-require-ctrl-alt-del]
# - Winlogon\DisableCAD = 1 without a policy. 1 here, no policy value; so on Windows 11 as well as on the Windows 10 test PC.
#   [query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
# ACCT-CAD, 1.35.0 (R-528): the text suggested that a PC in a domain asks for it by default. Two Microsoft pages
# disagree; the newer one (Policy CSP LocalPoliciesSecurityOptions) says it is not required, in a domain too, since
# Windows 8.
chk('ACCT-CAD', 'ACCT', 'Ctrl+Alt+Del required before signing in', 'Low', ['T1056.002'],
    'Ctrl+Alt+Del is a secure attention sequence: only Windows receives it. A program that draws a fake sign-in screen to collect passwords cannot answer it, so users who always press it first reach the real one.',
    'DisableCAD = 0 (policy)', 'Not set by policy: not required (Winlogon\\DisableCAD = 1)', 'Low', 'Everyone presses Ctrl+Alt+Del before signing in; on a tablet without a keyboard, Windows key + Power does the same.', S,
    targets=[reg(HK_POL_SYS, 'DisableCAD', 0, absentStatus='Fail')],
    basis='VERIFIED: security policy reference "Interactive logon: Do not require CTRL+ALT+DEL" (1 not required, 0 required); INFERENCE: with no policy value Windows reads Winlogon\\DisableCAD (1 on the Windows 10 22H2 test PC, outside a domain); DISA Windows 10 STIG and CIS 2.3.7.1',
    refs=[R_SECOPT + 'interactive-logon-do-not-require-ctrl-alt-del', R_CIS10])
# Sources of LOG-PSTRANSCRIPT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Key, value, off by default, Documents folder of the user by default. As stated.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings ;
#   C:\Windows\PolicyDefinitions\en-US\PowerShellExecutionPolicy.adml]
# - Controlled folder access blocks the writes. Own test of the project; no Microsoft source looked up. [Test of the project
#   on Windows 10 22H2 (basis); not repeated here because it needs a change of settings]
chk('LOG-PSTRANSCRIPT', 'LOG', 'PowerShell transcription on', 'Low', ['T1059.001'],
    'A transcript records each PowerShell session as it ran: the commands typed or sent and what they printed, including sessions started by scripts and remote sessions. Script block logging records the code; the transcript also records its output.',
    'EnableTranscripting = 1', 'Off', 'Low',
    'Every PowerShell session writes a text file, into the Documents folder of the user unless an output directory is set; the files grow over time and hold whatever was typed, including secrets typed at a prompt. With Controlled folder access on (AV-CFA), Defender blocks those writes to Documents and keeps no transcript, so set an output directory outside the protected folders first; for that reason no profile turns it on.', N,
    targets=[reg(HK_PSPOL + r'\Transcription', 'EnableTranscripting', 1, eff=0)],
    basis='VERIFIED: about_Group_Policy_Settings (Turn on PowerShell Transcription); VERIFIED on the Windows 10 22H2 test PC: with Controlled folder access on and no output directory, powershell.exe wrote no transcript and Defender logged event 1123 for Documents, while with an output directory under C:\\Windows\\Temp the transcript was written; INFERENCE: DISA Windows 10 STIG WN10-CC-000327 (V-252896) and CIS 18.10.86.2',
    refs=[R_PSGP, R_PSLOG, R_STIG10])
# Sources of AV-EMAILSCAN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Default off; formats; PST limits. AllowEmailScanning default 0; PST only of Outlook 2003 or older, not remediated.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender ;
#   https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus]
chk('AV-EMAILSCAN', 'AV', 'Defender scans mailbox files', 'Low', ['T1566.001'],
    'With e-mail scanning on, scheduled and on-demand scans look inside mail files (DBX, MBX and MIME), so a malicious attachment kept in one is found before someone opens it. The mail stores of current mail clients are not covered; the DISA STIG requires it.',
    'DisableEmailScanning = False', 'Off (True)', 'Low', 'Scheduled and on-demand scans take longer where such mail files are kept.', S,
    targets=[mp('DisableEmailScanning', False, def_=True)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference (DisableEmailScanning); Configure scanning options (DBX, MBX and MIME files; PST only from old Outlook, not remediated); INFERENCE: DISA Microsoft Defender Antivirus STIG V-75239 and CIS 18.10.42.13.3',
    refs=[R_MPPREF, 'https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus', R_STIG10])
# Sources of NET-RRAS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Disabled by default. RemoteAccess: already disabled.
#   [https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server]
# - Internet Connection Sharing is another service. SharedAccess is a service of its own, Manual. [query on the test PC
#   (Windows 11 Enterprise 26H2, 26300.10251)]
chk('NET-RRAS', 'NET', 'Routing and Remote Access service disabled', 'Medium', ['T1090', 'T1133'],
    'Routing and Remote Access turns the PC into a router or a dial-in and VPN server. Turned on by an attacker, it routes traffic between networks through the PC. A workstation does not need it.',
    'RemoteAccess Disabled', 'Disabled', 'Low', 'Only a PC that someone set up as a VPN or dial-in server or as a LAN router stops doing so. Internet Connection Sharing is a different service.', E,
    targets=[svc('RemoteAccess', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Disabled')], admin=True,
    basis='VERIFIED: Microsoft guidance on system services (RemoteAccess, start type Disabled by default); INFERENCE: CIS Windows 10 22H2 5.26; Disabled on Windows 10 22H2 (seen on the test PC)',
    refs=['https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server', R_CIS10])
# Sources of EXEC-IE11, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: Windows 10 1909 and later (minBuild 18363). Also LTSC 2019 (17763.1728, KB4598296), LTSB 2016
#   (14393.4225, KB4601318) and LTSB 2015 (10240.18842, KB4601331).
#   [https://learn.microsoft.com/en-us/deployedge/edge-ie-disable-ie11]
# - NotifyDisableIEOptions 0, 1, 2. 0 never, 1 always, 2 once per user.
#   [https://learn.microsoft.com/en-us/deployedge/edge-ie-disable-ie11]
# - LTSC and LTSB keep the app. The normal editions lost support on June 15, 2022; LTSB and LTSC still list IE11.
#   [https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge]
# EXEC-IE11, finding of 1.35.0 (R-460): the range began with Windows 10 1909 and so left out LTSB 2015, LTSB 2016 and LTSC
# 2019, the releases where Internet Explorer 11 still opens. The updates are those of "Disable Internet Explorer 11"
# (Microsoft Edge documentation), checked against the release history; that history no longer lists 10240.18842.
chk('EXEC-IE11', 'EXEC', 'Internet Explorer 11 disabled as a standalone browser', 'Medium', ['T1189', 'T1203'],
    'Internet Explorer 11 gets security fixes only where Windows still supports it, and its engine is a frequent target of drive-by exploits. On the LTSC and LTSB editions the app still opens; on the others Microsoft disabled it in February 2023, and the policy keeps it disabled. Sites that need it keep working in Microsoft Edge IE mode.',
    'Policy "Disable Internet Explorer 11 as a standalone browser" on (NotifyDisableIEOptions set)', 'Not configured', 'Low',
    'Starting iexplore.exe opens Microsoft Edge instead; with notification on, users are told why. IE mode in Edge is not affected.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Main', 'NotifyDisableIEOptions', 1, cmp='in', ok=[0, 1, 2], absentStatus='Fail')],
    applies={'minBuild': 10240, 'maxBuild': 19045, 'minUpdate': {'date': '2021-02-09', 'builds': [
        {'build': 10240, 'ubr': 18842, 'kb': 'KB4601331'}, {'build': 14393, 'ubr': 4225, 'kb': 'KB4601318'}, {'build': 17763, 'ubr': 1728, 'kb': 'KB4598296', 'date': '2021-01-21'},
        {'build': 18363, 'ubr': 1350, 'kb': 'KB4598298', 'date': '2021-01-21'}, {'build': 19041, 'ubr': 789, 'kb': 'KB4598291', 'date': '2021-02-02'},
        {'build': 19042, 'ubr': 789, 'kb': 'KB4598291', 'date': '2021-02-02'}, {'build': 19043, 'ubr': 0}, {'build': 19044, 'ubr': 0}, {'build': 19045, 'ubr': 0}]},
        'why': 'The policy came with the updates of early 2021 for Windows 10; Windows 11 has no Internet Explorer 11 app.'},
    basis='VERIFIED: inetres.admx on Windows 10 22H2 (the policy writes only NotifyDisableIEOptions 0, 1 or 2); Disable Internet Explorer 11 (the updates of each release; Microsoft Edge has to be installed); retirement FAQ (LTSC and LTSB editions keep the app); INFERENCE: CIS 18.10.34.1',
    refs=['https://learn.microsoft.com/en-us/deployedge/edge-ie-disable-ie11', R_IEFAQ, R_CIS10])
# Sources of EXEC-EXPLORERPROT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Meaning and default of the three values. 0 or absent keeps the protection.
#   [C:\Windows\PolicyDefinitions\WindowsExplorer.admx, Explorer.admx;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-fileexplorer]
chk('EXEC-EXPLORERPROT', 'EXEC', 'File Explorer keeps DEP, heap termination and shell protocol protected mode', 'Medium', ['T1203', 'T1204.002'],
    'Three policies turn off protections of File Explorer: Data Execution Prevention, the end of Explorer when its heap is corrupted, and the protected mode of the shell protocol, which limits what a link opened from a web page or document can start. Each makes a crafted file, folder or link easier to exploit.',
    'NoDataExecutionPrevention = 0, NoHeapTerminationOnCorruption = 0, PreXPSP2ShellProtocolBehavior = 0', 'Not configured (all protections on)', 'None',
    'No expected breakage: these are the Windows defaults. Old shell extensions that crash Explorer keep crashing it instead of running on.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoDataExecutionPrevention', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoHeapTerminationOnCorruption', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'PreXPSP2ShellProtocolBehavior', 0, eff=0)],
    basis='VERIFIED: Policy CSP FileExplorer (TurnOffDataExecutionPreventionForExplorer, TurnOffHeapTerminationOnCorruption); INFERENCE: CIS 18.10.28.2 to 18.10.28.4 and DISA Windows 10 STIG',
    refs=[R_FECSP, R_CIS10])
# Sources of CRED-RESTRICTEDADMIN, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - DisableRestrictedAdmin 0 accepts, absent refuses; AllowProtectedCreds. same; off by default since the update of July 2014.
#   [https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard ;
#   https://learn.microsoft.com/en-us/security-updates/securityadvisories/2016/2871997]
# - Aquatic Panda. named there. [https://attack.mitre.org/techniques/T1550/002/]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1550/002/ ; https://attack.mitre.org/techniques/T1021/001/]
chk('CRED-RESTRICTEDADMIN', 'CRED', 'Remote Desktop does not accept logons that need no password (Restricted Admin)', 'High', ['T1550.002', 'T1021.001'],
    'DisableRestrictedAdmin = 0, or the policy "Remote host allows delegation of non-exportable credentials", makes this PC accept Restricted Admin and Remote Credential Guard connections, which sign in without sending a reusable password. Attackers set the value so that a stolen NTLM hash is enough to open a Remote Desktop session (pass the hash).',
    'DisableRestrictedAdmin not set, or not 0 (the policy AllowProtectedCreds = 1, which the Microsoft Security Baseline sets as MSB-10671, is shown as Info)', 'Not set: such logons are refused', 'None',
    'Read-only. Remove the value unless you connect to this PC with Remote Credential Guard or Restricted Admin on purpose.', N,
    eval_='Test-PlRestrictedAdmin',
    basis='VERIFIED: Remote Credential Guard (DisableRestrictedAdmin = 0 on the host accepts such connections); Policy CSP CredentialsDelegation (AllowProtectedCreds); security advisory 2871997 (off by default since 2014); MITRE ATT&CK T1550.002 (Aquatic Panda turned it on through the registry)',
    refs=[R_RCG, 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-credentialsdelegation', 'https://learn.microsoft.com/en-us/security-updates/securityadvisories/2016/2871997', R_T1550])
# Sources of CRED-LSADUMP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - LocalDumps, DumpType 2, folder of the system profile. same.
#   [https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps]
# - ReportingMode bit 2 and GlobalFlag 0x200. LOCAL_DUMP is 0x2.
#   [https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/registry-entries-for-silent-process-exit]
# - only partly so in 1.34.0: covers full dumps for every program. DumpType 0 with CustomDumpFlags lets the setter choose the
#   content; the code tests DumpType 2 only. [https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps ;
#   src\40_eval.ps1 line 2844]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1003/001/]
chk('CRED-LSADUMP', 'CRED', 'No dump of LSASS set up through crash reporting', 'Critical', ['T1003.001'],
    'Windows Error Reporting and the silent process exit monitor can be told to write a memory dump of lsass.exe to a folder. The dump holds the credentials LSASS keeps in memory, and Windows itself writes it, which slips past tools that watch for programs reading LSASS.',
    'No LocalDumps key for lsass.exe, no full dumps for every program, no local dump in SilentProcessExit for lsass.exe, no lsass dump file', 'Absent', 'None',
    'Read-only. Delete the keys and values listed under Detail, delete the dump files, and find out who set them. Full dumps for every program are common on developer PCs.', N,
    eval_='Test-PlLsassDumpConfig', admin=True,
    basis='VERIFIED: Collecting User-Mode Dumps (LocalDumps per program, DumpType 2 = full dump, dumps of system services under the system profile); Deep Instinct LSASS Shtinkering (needs LocalDumps DumpType 2); MITRE ATT&CK T1003.001; INFERENCE: SilentProcessExit ReportingMode 2 (local dump) with GlobalFlag 0x200',
    refs=[R_WERDUMP, 'https://github.com/deepinstinct/Lsass-Shtinkering', R_T1003])
HK_USRSYS = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System'
# Sources of PERS-USERTOOLS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - was wrong in 1.34.0: two policy values of the user do it without administrator rights. inheritance is off: the user has
#   read only, SYSTEM and Administrators full control. [ACL of HKCU\Software\Microsoft\Windows\CurrentVersion\Policies on the
#   test PC (26H2)]
# - DisableTaskMgr and DisableRegistryTools, key and values. 1 blocks; DisableRegistryTools 2 also blocks silent use.
#   [C:\Windows\PolicyDefinitions\CtrlAltDel.admx; Shell-CommandPrompt-RegEditTools.admx]
# - ATT&CK T1112, T1685. both active in version 20. [https://attack.mitre.org/techniques/T1112/ and T1685/]
# PERS-USERTOOLS, 1.35.0 (R-528): the text said that this needs no administrator rights. The Policies key of a user
# gives the user read access only; SYSTEM and Administrators write it (rights of
# HKCU\Software\Microsoft\Windows\CurrentVersion\Policies on Windows 11 26H2). R-380 in docs/REVIEW.md had this wrong.
chk('PERS-USERTOOLS', 'PERS', 'Task Manager and the registry editor are not blocked', 'Medium', ['T1112', 'T1685'],
    'Malware switches off Task Manager and the registry editor for the user, so that nobody ends its process or removes its start entry. Two policy values of the user do it; writing them takes administrator rights once. DisableRegistryTools also stops reg.exe, and so the scripts that clean up with it. On a school PC or a kiosk whoever manages the PC may have set them.',
    'DisableTaskMgr and DisableRegistryTools absent or 0', 'Not set: both can be started', 'Low',
    'The user can start Task Manager and the registry editor again. Leave the values where whoever manages this PC blocked them on purpose.', N,
    targets=[reg(HK_USRSYS, 'DisableTaskMgr', None, eff=0, cmp='in', ok=[0]), reg(HK_USRSYS, 'DisableRegistryTools', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: Policy CSP ADMX_CtrlAltDel DisableTaskMgr (value and key), ADMX_ShellCommandPromptRegEditTools DisableRegedit (key), and the policy files of Windows 11 25H2 (CtrlAltDel.admx: DisableTaskMgr 1; Shell-CommandPrompt-RegEditTools.admx: DisableRegistryTools 1, or 2 to stop silent use as well)', refs=[R_CADCSP, R_REGEDITCSP, R_ADMX25H2])
# Sources of PERS-DRIFT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - compares journal with state now. read only, as described. [src\40_eval.ps1
#   (Test-PlJournalDrift)]
# - was wrong in 1.34.0: a setting Group Policy manages lasts only until the next refresh. by default an extension reapplies
#   its settings only when a GPO or the list of GPOs changed.
#   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing]
# - no source found: same for MDM. no Microsoft page found that says when an unchanged MDM value is written again.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1685/ ; https://attack.mitre.org/techniques/T1112/]
# PERS-DRIFT, 1.35.0 (R-528): an unchanged policy is not written again at a refresh: an extension of Group Policy
# works only when a GPO or the list of them changed (Group Policy processing, Microsoft Learn). So a value that Group
# Policy manages can stay changed for a long time.
chk('PERS-DRIFT', 'PERS', 'Settings Palisade applied still hold (no drift)', 'Medium', ['T1685', 'T1112'],
    'Palisade writes down every change it makes. When a setting it applied has changed since, something else changed it back: Group Policy or MDM, another tool, an update, a person, or malware lowering a protection.',
    'Every setting is still as Palisade left it', 'n/a', 'None',
    'Read-only. Each changed setting is listed under Detail with what Palisade set and when. Find out what changed it before applying it again.', N,
    eval_='Test-PlJournalDrift', admin=True,
    basis='INFERENCE: the change journal of this PC (the state read back after each change) compared with the state now')
# Sources of PRIV-SECLOGON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Manual by default, no guidance from Microsoft. Same; the page is written for Server 2016.
#   [https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server;
#   query on the test PC (Windows 11 Enterprise 26H2, 26300.10251)]
chk('PRIV-SECLOGON', 'PRIV', 'Secondary Logon service disabled', 'Low', ['T1134.002'],
    'Secondary Logon starts programs under another account (Run as different user, runas.exe, CreateProcessWithLogonW). With stolen credentials it starts a program as that account without signing out; the DISA STIG requires it disabled.',
    'seclogon Disabled', 'Manual', 'Medium',
    'Run as different user and runas.exe stop working, and so do programs that ask for another account\'s password to start a part of themselves. Run as administrator is not affected.', N,
    targets=[svc('seclogon', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')], admin=True,
    basis='INFERENCE: DISA Windows 10 STIG V-74719 (WN10-00-000175, Disabled), from the HardeningKitty transcription; Microsoft\'s guidance on system services gives no recommendation for it; Manual and stopped on the Windows 10 22H2 test PC',
    refs=[R_STIG10, 'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'])

def pers(id, title, sev, attack, risk, fn, admin=False, basis='INFERENCE: inventory engine heuristics', refs=None):
    chk(id, 'PERS', title, sev, attack, risk, 'No findings', 'n/a', 'None',
        'Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.', N,
        eval_='Test-PlInventoryFinding', stage='Post', admin=admin, basis=basis, refs=refs)

# Sources of PERS-IFEO, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Debugger starts a program instead of the target; MonitorProcess starts one when it exits silently. both described;
#   ntdll.dll, KernelBase.dll and WerFault.exe of the test PC hold the names. [https://attack.mitre.org/techniques/T1546/012/
#   ; https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/registry-entries-for-silent-process-exit]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/012/]
pers('PERS-IFEO', 'No Image File Execution Options debugger or SilentProcessExit hijacks', 'Critical', ['T1546.012'],
     'IFEO "Debugger" and SilentProcessExit "MonitorProcess" values make Windows launch attacker code whenever a target executable starts or exits.', 'Test-PlIfeoFinding',
    refs=['https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/registry-entries-for-silent-process-exit'])
# Sources of PERS-ACCESSIBILITY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - replaced or redirected accessibility program gives a SYSTEM shell at the sign-in screen. described there.
#   [https://attack.mitre.org/techniques/T1546/008/]
# - all nine programs exist. sethc, utilman, osk, narrator, magnify, displayswitch, atbroker, voiceaccess, eoaexperiences are
#   there. [C:\Windows\System32\ of the test PC (26H2)]
# - no source found: voiceaccess and eoaexperiences can be used the same way. no source; not tried.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/008/]
pers('PERS-ACCESSIBILITY', 'Accessibility binaries are genuine (sticky keys backdoor)', 'Critical', ['T1546.008'],
     'Replacing sethc/utilman/osk/narrator/magnify/displayswitch/atbroker, or Voice access and the text cursor indicator of Windows 11 (voiceaccess, eoaexperiences), with cmd.exe, or pointing their IFEO Debugger at a shell, gives a SYSTEM shell at the logon screen.', 'Test-PlAccessibilityFinding')
# Sources of PERS-WINLOGON, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Shell and Userinit. read by winlogon.exe; defaults explorer.exe and userinit.exe,.
#   [https://attack.mitre.org/techniques/T1547/004/ ; winlogon.exe of the test PC]
# - was wrong in 1.34.0: GinaDLL is among the values that run. GINA DLLs are ignored since Windows Vista; no program of 26H2
#   holds the name. [https://learn.microsoft.com/en-us/windows/win32/secauthn/winlogon-and-gina]
# - no source found: Notify packages run at every sign-in. both name them, neither says for which Windows; the name is still
#   in winlogon.exe. [https://attack.mitre.org/techniques/T1547/004/ ;
#   https://learn.microsoft.com/en-us/windows/win32/secauthn/winlogon-notification-packages]
# - credential providers, filters, GP extensions. hold the key names. [credprovhost.dll and gpsvc.dll of the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/004/ ; https://attack.mitre.org/techniques/T1556/ ;
#   https://attack.mitre.org/techniques/T1547/]
# PERS-WINLOGON, 1.35.0 (R-528): GINA DLLs are ignored since Windows Vista (Winlogon and GINA, Microsoft Learn), and
# no program of 26H2 holds the name: GinaDLL is listed as a leftover worth a look, not as something that runs. For
# Notify packages no source says which Windows still loads them; winlogon.exe holds the name.
pers('PERS-WINLOGON', 'Winlogon and the sign-in screen load nothing beyond the default', 'Critical', ['T1547.004', 'T1556', 'T1547'],
     'Programs appended to Winlogon Shell or Userinit, a shell set by policy, other Winlogon start values, Notify packages, credential providers and Group Policy extensions all run at every sign-in, several of them with the password in hand. Windows ships each with one known content or a set of its own components, so anything else stands out.',
     'Test-PlWinlogonFinding',
     basis='VERIFIED: Winlogon Shell, Userinit and Notify per the MITRE ATT&CK technique page; INFERENCE: the other values and what a default Windows holds in them (docs/RESEARCH-1.10.md lists each with its source)',
     refs=['https://attack.mitre.org/techniques/T1547/004/', 'https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns'])
# Sources of PERS-APPINIT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: AppInit_DLLs load into every program that uses user32. the mechanism is off since Windows 8 when
#   Secure Boot is on. [https://learn.microsoft.com/en-us/windows/win32/dlls/secure-boot-and-appinit-dlls ;
#   https://attack.mitre.org/techniques/T1546/010/]
# - AppCertDlls load into every process made through CreateProcess. same functions named; kernel32.dll holds the key name.
#   [https://attack.mitre.org/techniques/T1546/009/ ; kernel32.dll of the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/010/ ; https://attack.mitre.org/techniques/T1546/009/]
# PERS-APPINIT, 1.35.0 (R-528): Windows ignores AppInit_DLLs while Secure Boot is on (AppInit DLLs and Secure Boot,
# Microsoft Learn), and otherwise only with LoadAppInit_DLLs = 1. AppCertDlls has no such limit.
pers('PERS-APPINIT', 'AppInit_DLLs and AppCertDlls are empty', 'High', ['T1546.010', 'T1546.009'],
     'AppInit_DLLs load into every user32-linked process and AppCertDlls into every process created via CreateProcess*: both are classic system-wide injection points. Windows ignores AppInit_DLLs while Secure Boot is on, and AppCertDlls never.', 'Test-PlAppInitFinding')
# Sources of PERS-LSA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - packages and password filters get clear text credentials. password filters at a password change, security packages at
#   sign-in. [https://attack.mitre.org/techniques/T1556/002/ ; https://attack.mitre.org/techniques/T1547/005/]
# - places read. Notification Packages under Lsa; defaults here msv1_0 and scecli.
#   [https://learn.microsoft.com/en-us/windows/win32/secmgmt/installing-and-registering-a-password-filter-dll ; lsasrv.dll,
#   samsrv.dll]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/002/ ; https://attack.mitre.org/techniques/T1547/005/ ;
#   https://attack.mitre.org/techniques/T1556/002/]
pers('PERS-LSA', 'No non-default LSA authentication, security or notification packages', 'High', ['T1547.002', 'T1547.005', 'T1556.002'],
     'Malicious LSA packages and password filters receive cleartext credentials at every logon and password change.', 'Test-PlLsaPackagesFinding',
    refs=['https://learn.microsoft.com/en-us/windows/win32/secmgmt/installing-and-registering-a-password-filter-dll'])
# Sources of PERS-WMI, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - permanent consumers run commands and scripts. CommandLineEventConsumer starts any process, ActiveScriptEventConsumer a
#   script. [https://learn.microsoft.com/en-us/windows/win32/wmisdk/standard-consumer-classes ;
#   https://attack.mitre.org/techniques/T1546/003/]
# - no source found: some management agents use them. plausible, no source looked up.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/003/]
pers('PERS-WMI', 'No suspicious WMI event subscriptions', 'High', ['T1546.003'],
     'Permanent WMI subscriptions (CommandLine/ActiveScript consumers) give fileless, reboot-surviving persistence.', 'Test-PlWmiFinding', admin=True,
    refs=['https://learn.microsoft.com/en-us/windows/win32/wmisdk/standard-consumer-classes'])
# Sources of PERS-RUNKEYS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Run, RunOnce, Startup folders. the four keys and both folders.
#   [https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys ;
#   https://attack.mitre.org/techniques/T1547/001/]
# - no source found: most common autostart places of commodity malware. ATT&CK describes the method, no source ranks it.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/001/]
pers('PERS-RUNKEYS', 'Run keys and Startup folders contain no suspicious entries', 'High', ['T1547.001'],
     'Run/RunOnce keys and Startup folders are the most common autostart locations for commodity malware and RATs.', 'Test-PlRunKeysFinding',
    refs=['https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys'])
# Sources of PERS-ASEP, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Autoruns categories. same groups. [https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns]
# - only partly so in 1.34.0: Windows starts something from every place listed. no file holds RunServices, RunServicesOnce,
#   GinaDLL, AutoStartOnConnect, ServiceControlManagerExtension, SharedTaskScheduler, LangBarAddin, Fax\Device Providers, Font
#   Drivers, ReflectDebugger; the other rows are read. [string search of the programs of build 26300 for each name]
# - only partly so in 1.34.0: what a default Windows holds. matches here; the text itself says it is from memory. [registry of
#   the test PC]
# - 30 ATT&CK ids exist. no technique removed or renamed. [attack.mitre.org 20.1 to 20.2 changelog]
pers('PERS-ASEP', 'Startup and load locations hold nothing beyond what a default Windows has', 'High',
     ['T1037.001', 'T1547.014', 'T1547.001', 'T1546.001', 'T1546.002', 'T1546.011', 'T1137.002', 'T1574.012', 'T1574.014', 'T1556.008',
      'T1547', 'T1546', 'T1546.012', 'T1546.015', 'T1574.001', 'T1574.007', 'T1574.011', 'T1547.005', 'T1547.008', 'T1547.012', 'T1053.005',
      'T1553.003', 'T1137.004', 'T1137.006', 'T1176', 'T1546.008', 'T1202', 'T1574', 'T1185', 'T1685'],
     'Windows starts programs and loads DLLs by itself from many more places than the Run keys: logon scripts, Active Setup, policy and legacy run values, Group Policy scripts, crash and verifier debuggers, the commands for program file types, the known DLL list, shell extensions, LSA and security provider lists, Winsock, print and codec providers, the handlers that verify signatures, Office add-ins, the debuggers and open commands of packaged apps, assistive technologies, provisioning commands, the install folder of WSL, the browser of WebView2, Windows Terminal started at sign-in with commands of its own, a Linux kernel of its own for WSL 2, Sysmon moved off its altitude, the undocumented HVCIDisallowedImages list that keeps the drivers of security tools from loading, and more. A default Windows leaves each of them empty, with one known value, or with its own components only, so a file or command beyond that stands out. The check follows the autostart categories of Sysinternals Autoruns.',
     'Test-PlWatchedFinding',
     basis='VERIFIED: the Autoruns categories (Microsoft Learn) and, for the rows that name one, the location and its reported use per the MITRE ATT&CK technique page; INFERENCE: what a default Windows holds in each location, written from memory and cross-checked against the default values that public Sigma autostart rules filter out, until a snapshot of a clean installation is compared (docs/RESEARCH-1.5.md and docs/RESEARCH-1.10.md list each row)',
     refs=['https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns', 'https://attack.mitre.org/techniques/T1547/001/', 'https://attack.mitre.org/techniques/T1037/001/',
           'https://attack.mitre.org/techniques/T1547/014/', 'https://attack.mitre.org/techniques/T1546/011/', 'https://attack.mitre.org/techniques/T1574/012/',
           'https://attack.mitre.org/techniques/T1556/008/', 'https://attack.mitre.org/techniques/T1553/003/'])
# Sources of PERS-TASKS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - tasks without SD are not listed. deleting the SD value hides a task from schtasks and Task Scheduler.
#   [https://attack.mitre.org/techniques/T1053/005/]
# - only partly so in 1.34.0: looks for hidden registered tasks. ATT&CK also names changing the Index value; the code tests SD
#   only. [https://attack.mitre.org/techniques/T1053/005/ ; src\60_inventory.ps1 line 2632]
# - no source found: most used persistence in hands-on intrusions. no source looked up ranks it.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1053/005/]
pers('PERS-TASKS', 'No suspicious scheduled tasks', 'High', ['T1053.005'],
     'Scheduled tasks are the most-used persistence mechanism in hands-on intrusions. Hidden tasks, encoded PowerShell and LOLBin actions stand out. A task registered without a security descriptor keeps running while Task Scheduler no longer lists it.', 'Test-PlTasksFinding',
     refs=['https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/'])
# Sources of PERS-SERVICES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - services and ServiceDll. svchost loads the DLL named by ServiceDll. [https://attack.mitre.org/techniques/T1543/003/ ;
#   https://attack.mitre.org/techniques/T1505/005/]
# - only partly so in 1.34.0: run as SYSTEM at boot. many svchost services run as LocalService or NetworkService, or start on
#   demand. [services of the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1543/003/]
pers('PERS-SERVICES', 'No suspicious services (including svchost ServiceDll)', 'High', ['T1543.003'],
     'Malicious services, or legitimate svchost groups pointed at a rogue ServiceDll, run as SYSTEM at boot.', 'Test-PlServicesFinding')
# Sources of PERS-DRIVERS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - unsigned or user-path drivers point to rootkits or vulnerable drivers. described there.
#   [https://attack.mitre.org/techniques/T1014/ ; https://attack.mitre.org/techniques/T1068/ ;
#   https://attack.mitre.org/techniques/T1543/003/]
pers('PERS-DRIVERS', 'No unsigned or suspicious kernel drivers', 'High', ['T1543.003', 'T1014', 'T1068'],
     'Unsigned, untrusted or user-path drivers indicate rootkits or BYOVD tooling.', 'Test-PlDriversFinding')
# Sources of PERS-NETSH, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - helper DLLs load when netsh runs. key HKLM\SOFTWARE\Microsoft\Netsh. [https://attack.mitre.org/techniques/T1546/007/ ;
#   netsh.exe of the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/007/]
pers('PERS-NETSH', 'No non-default netsh helper DLLs', 'Medium', ['T1546.007'],
     'Netsh helper DLLs load whenever netsh runs, which some admin tooling does regularly.', 'Test-PlNetshFinding')
# Sources of PERS-PRINT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - monitors and processors are loaded by the spooler as SYSTEM at boot. spooler LocalSystem, automatic.
#   [https://attack.mitre.org/techniques/T1547/010/ ; https://attack.mitre.org/techniques/T1547/012/ ; service Spooler of the
#   test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/010/ ; https://attack.mitre.org/techniques/T1547/012/]
pers('PERS-PRINT', 'Print monitors and processors are Microsoft-signed', 'Medium', ['T1547.010', 'T1547.012'],
     'Port monitors and print processors are DLLs loaded by the SYSTEM spooler at boot.', 'Test-PlPrintFinding')
# Sources of PERS-TIMEPROV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - W32Time loads provider DLLs as LocalService. DllName under TimeProviders; service account LocalService here.
#   [https://attack.mitre.org/techniques/T1547/003/ ;
#   https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/003/]
pers('PERS-TIMEPROV', 'Time providers are Microsoft-signed', 'Medium', ['T1547.003'],
     'W32Time loads provider DLLs as LocalService at startup.', 'Test-PlTimeProvidersFinding',
    refs=['https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings'])
# Sources of PERS-BOOTEXEC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - BootExecute and its default. autocheck autochk *. [https://attack.mitre.org/techniques/T1547/001/ ; registry of the test
#   PC]
# - only partly so in 1.34.0: ATT&CK T1547. the sub-technique T1547.001 names BootExecute.
#   [https://attack.mitre.org/techniques/T1547/001/]
# - no source found: runs ahead of antivirus. no source; antivirus services start later, their boot drivers earlier.
# PERS-BOOTEXEC, 1.35.0 (R-528): the technique that names BootExecute is T1547.001, not its parent. "Ahead of AV" had
# no source: the drivers of an antivirus start at boot, its services later.
pers('PERS-BOOTEXEC', 'Session Manager BootExecute is default', 'High', ['T1547.001'],
     'BootExecute programs run before Win32 starts, before the services of an antivirus do.', 'Test-PlBootExecuteFinding')
# Sources of PERS-ROOTCA, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - a root certificate allows interception and trusted signing. described there.
#   [https://attack.mitre.org/techniques/T1553/004/]
# - compared with Microsoft's list. Windows downloads the list of trusted roots, the code reads that copy.
#   [https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates ;
#   src\60_inventory.ps1 line 724]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1553/004/]
pers('PERS-ROOTCA', 'No unexpected trusted root certificates', 'Medium', ['T1553.004'],
     'A rogue root CA lets an attacker intercept TLS silently and sign code that the machine trusts. Every root that is not on Microsoft\'s list of trusted roots is shown; one your organization, an antivirus or an inspection product added is expected.', 'Test-PlRootCaFinding',
    refs=['https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates'])
# Sources of PERS-COM, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - HKCU classes win over HKLM without administrator rights. the user's entries have priority.
#   [https://learn.microsoft.com/en-us/windows/win32/sysinfo/hkey-classes-root-key ;
#   https://attack.mitre.org/techniques/T1546/015/]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/015/]
pers('PERS-COM', 'Per-user COM overrides (review)', 'Low', ['T1546.015'],
     'HKCU CLSID InprocServer32 entries override machine COM registrations without admin rights. Common for persistence, but also used by OneDrive/Teams.', 'Test-PlComFinding',
    refs=['https://learn.microsoft.com/en-us/windows/win32/sysinfo/hkey-classes-root-key'])
# Sources of PERS-POLICY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - policy values switch protections off. described there. [https://attack.mitre.org/techniques/T1685/]
# - only partly so in 1.34.0: DisableAntiSpyware and DisableAntiVirus = 1: "Defender disabled by policy". ignored on devices
#   onboarded to Defender for Endpoint from platform 4.18.2108.4 on, and guarded by tamper protection.
#   [https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1685/]
# PERS-POLICY, 1.35.0 (R-528): with tamper protection on, and on a PC in Defender for Endpoint from platform
# 4.18.2108.4, Windows ignores DisableAntiSpyware (Microsoft Learn), so such a value shows an attempt, not that
# Defender is off.
pers('PERS-POLICY', 'No security-weakening policy values', 'High', ['T1685'],
     'Policy keys are where attackers and debloat scripts switch off Defender, updates, SmartScreen and logging.', 'Test-PlPolicyFinding')
# Sources of PERS-UNATTEND, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - answer files can hold passwords in clear text or encoded. hiding is no encryption, and only for local accounts.
#   [https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/wsim/hide-sensitive-data-in-an-answer-file]
# - deleting them is safe. Microsoft tells makers to delete the cached file.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview]
# - was wrong in 1.34.0: all places are read. two places of the documented search order are missing.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview (search order) ;
#   tools\rules_src.py UNATTEND_PATHS]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1552/001/]
pers('PERS-UNATTEND', 'No unattend/sysprep files with stored credentials', 'High', ['T1552.001'],
     'Leftover Unattend.xml/sysprep files often contain local admin passwords (in clear text or base64, not encrypted).', 'Test-PlUnattendFinding',
    refs=['https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/wsim/hide-sensitive-data-in-an-answer-file', 'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview'])
# Sources of PERS-LISTENERS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - listeners expose services; remote tools and odd ports. described there. [https://attack.mitre.org/techniques/T1571/ ;
#   https://attack.mitre.org/techniques/T1219/]
pers('PERS-LISTENERS', 'Non-Microsoft listeners on all interfaces (review)', 'Medium', ['T1571', 'T1219'],
     'Third-party or unsigned processes listening on 0.0.0.0/:: expose services, and are how backdoors and RATs accept connections.', 'Test-PlListenersFinding')

# ---- hiding places (1.15.0): the Hiding places part of the inventory, and the additions to the processes and
# drivers parts. docs/RESEARCH-1.15.md lists each place with its sources.
R_LOLD = 'https://www.loldrivers.io/'
R_ATT = 'https://attack.mitre.org/techniques/'
R_SIGMAPIPES = 'https://github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created'
# Sources of PERS-BITS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - a job survives restarts, is retried and can start a program at its end. kept 90 days without activity by default; the
#   program runs on completion or error. [https://attack.mitre.org/techniques/T1197/ ;
#   https://learn.microsoft.com/en-us/windows/win32/api/bits1_5/nf-bits1_5-ibackgroundcopyjob2-setnotifycmdline ;
#   https://learn.microsoft.com/en-us/windows/win32/bits/group-policies]
# - Get-BitsTransfer -AllUsers needs an administrator. stated there.
#   [https://learn.microsoft.com/en-us/powershell/module/bitstransfer/get-bitstransfer]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1197/]
pers('PERS-BITS', 'No BITS job starts a program when it ends', 'High', ['T1197'],
     'A BITS transfer job survives restarts and is retried for days, and it can name a program that BITS starts when the transfer completes or fails. Malware uses that to download itself again and to come back after it was removed, from a service of Windows that firewalls let through.',
     'Test-PlInventoryFinding', admin=True,
     basis='VERIFIED: MITRE ATT&CK T1197 (SetNotifyCmdLine, a program run when a job completes or errors) and Get-BitsTransfer -AllUsers (Microsoft Learn); INFERENCE: a job that downloads a program into a folder users can write',
     refs=[R_ATT + 'T1197/', 'https://learn.microsoft.com/en-us/powershell/module/bitstransfer/get-bitstransfer'])
# Sources of PERS-PSPROFILE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - paths of Windows PowerShell 5.1 and of PowerShell 7. $PSHOME for all users, Documents\WindowsPowerShell and
#   Documents\PowerShell for one.
#   [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles?view=powershell-5.1
#   and ?view=powershell-7.5]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1546/013/]
pers('PERS-PSPROFILE', 'No PowerShell profile runs for every user or holds malware-like commands', 'Medium', ['T1546.013'],
     'A PowerShell profile runs at the start of every session that loads profiles. One in the folder of PowerShell runs for every account, administrators included, and a line added to an account\'s profile runs each time that account opens PowerShell.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the profile paths of PowerShell 7 under $PSHOME and the Documents folder (about_Profiles, Microsoft Learn) and MITRE ATT&CK T1546.013; INFERENCE: the WindowsPowerShell paths of Windows PowerShell 5.1, and which profiles to flag',
     refs=[R_ATT + 'T1546/013/', 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles'])
# Sources of PERS-SHORTCUTS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - a changed shortcut runs another command. described there. [https://attack.mitre.org/techniques/T1547/009/]
# - only partly so in 1.34.0: a shortcut can start the browser with an extension from a folder. Google removed
#   --load-extension from Chrome 137 (2025); Chromium and Chrome for Testing keep it.
#   [https://developer.chrome.com/blog/extension-news-june-2025]
# - no source found: Edge and Brave still obey the switch. no source; not tried.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1547/009/ ; https://attack.mitre.org/techniques/T1176/001/]
# PERS-SHORTCUTS, 1.35.0 (R-528): Google took --load-extension out of Chrome 137 (developer.chrome.com, extension news
# of June 2025); Chromium and Chrome for Testing still have it. Whether Edge and Brave obey was not tried. The remote
# debugging switches are flagged as well.
pers('PERS-SHORTCUTS', 'Shortcuts start what their name says', 'Medium', ['T1547.009', 'T1176.001'],
     'A shortcut on the desktop, in the Start menu or on the taskbar can be changed to start a script host with a download command, or a browser with an extension loaded from a folder (current Google Chrome no longer takes that switch) or open to remote debugging, while it keeps its name and icon. Each click then runs the attacker\'s command.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1547.009 and T1176.001; INFERENCE: the browser switches and script hosts that are flagged',
     refs=[R_ATT + 'T1547/009/', R_ATT + 'T1176/001/'])
# Sources of PERS-BROWSEREXT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - ExtensionInstallForcelist key and "id;update URL" entries. key SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist,
#   entries numbered from 1. [https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/extensioninstallforcelist]
# - locations 4 unpacked, 8 command line. kUnpacked 4, kCommandLine 8.
#   [https://raw.githubusercontent.com/chromium/chromium/main/extensions/common/mojom/manifest.mojom]
# - Extensions registry keys, update_url must be the store. same keys; Windows accepts store addresses only.
#   [https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions ;
#   https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/alternate-distribution-options]
# - was wrong in 1.34.0: a forced extension comes back with the next policy refresh. unchanged Group Policy is not reapplied
#   at a refresh by default.
#   [https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1176/001/]
pers('PERS-BROWSEREXT', 'No browser extension is forced in or loaded from a folder', 'High', ['T1176.001'],
     'An extension sees every page the browser opens, passwords and cookies included. Malware installs its own through the ExtensionInstallForcelist policy or the Extensions registry keys, where the browser\'s page cannot remove it, or loads it unpacked from a folder.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the Extensions registry keys and their update_url value, which must point to the Chrome Web Store on Windows (Chrome for Developers), the install locations 4 (unpacked) and 8 (command line) of an extension (Chromium source, manifest.mojom); INFERENCE: the ExtensionInstallForcelist policy key and its entries of an id and an update address, and that the preferences keep extensions under extensions.settings' '. VERIFIED (1.35.0): ExtensionInstallForcelist key and "id;update URL" entries: key SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist, entries numbered from 1; Extensions registry keys, update_url must be the store: same keys; Windows accepts store addresses only',
     refs=[R_ATT + 'T1176/001/', 'https://chromeenterprise.google/policies/#ExtensionInstallForcelist', 'https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions',
           'https://chromium.googlesource.com/chromium/src/+/main/extensions/common/mojom/manifest.mojom', 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/extensioninstallforcelist', 'https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/alternate-distribution-options'])
# Sources of PERS-PORTPROXY, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - rule kinds v4tov4, v4tov6, v6tov4, v6tov6. same four.
#   [https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy]
# - IP Helper forwards and reads Services\PortProxy. holds the full key path and the rule kinds.
#   [C:\Windows\System32\iphlpsvc.dll]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1090/001/]
pers('PERS-PORTPROXY', 'No port forwarding rules (netsh portproxy)', 'Medium', ['T1090.001'],
     'A rule of netsh interface portproxy makes the IP Helper service listen on a port and pass every connection on: an attacker reaches other computers through this one, or puts Remote Desktop behind a harmless-looking port. A default Windows has none.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the v4tov4, v4tov6, v6tov4 and v6tov6 rules of netsh interface portproxy (Microsoft Learn) and MITRE ATT&CK T1090.001; INFERENCE: that the IP Helper service does the forwarding and keeps the rules under its PortProxy key',
     refs=[R_ATT + 'T1090/001/', 'https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy'])
# Sources of PERS-HIDDENACCT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - UserList value 0 hides from the sign-in screen. same key and value. [https://attack.mitre.org/techniques/T1564/002/]
# - only partly so in 1.34.0: also hides from Settings. the Settings DLL holds the key name; not tried.
#   [C:\Windows\System32\SystemSettings.UserAccountsHandlers.dll]
# - no source found: net user leaves out names that end in $. only security vendors say it, no Microsoft page.
#   [https://www.elastic.co/guide/en/security/current/creation-of-a-hidden-local-user-account.html]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1564/002/ ; https://attack.mitre.org/techniques/T1036/010/]
pers('PERS-HIDDENACCT', 'No local account is hidden', 'High', ['T1564.002', 'T1036.010'],
     'A value of 0 under Winlogon\\SpecialAccounts\\UserList hides an account from the sign-in screen and from Settings, and a name that ends in $ is left out by net user. An attacker keeps an administrator account that way.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1564.002 (the SpecialAccounts\\UserList value) and T1036.010',
     refs=[R_ATT + 'T1564/002/', R_ATT + 'T1036/010/'])
# Sources of PERS-REMOTE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - key files, DefaultShell, administrators_authorized_keys; AuthorizedKeysCommand not supported. stated there.
#   [https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration]
# - Shadow 2 and 4 = no consent. 2 full control and 4 view, both without the user's permission.
#   [C:\Windows\PolicyDefinitions\TerminalServer.admx ; en-US\TerminalServer.adml lines 519-523]
# - ServiceDll termsrv.dll, RDP Wrapper. same value. [https://attack.mitre.org/techniques/T1505/005/ ; registry of the test
#   PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1098/004/ ; https://attack.mitre.org/techniques/T1505/005/ ;
#   https://attack.mitre.org/techniques/T1021/001/ ; https://attack.mitre.org/techniques/T1021/004/]
pers('PERS-REMOTE', 'No unknown doors for signing in from elsewhere', 'High', ['T1098.004', 'T1505.005', 'T1021.001', 'T1021.004'],
     'An SSH key in an authorized_keys file signs in without a password, so does a certificate of an authority named by TrustedUserCAKeys, a changed DefaultShell or a ForceCommand in sshd_config runs a program at each SSH sign-in, a Subsystem line starts any program for a client that asks for it, a replaced Remote Desktop service DLL (RDP Wrapper) and shadowing without consent let others into sessions. None of them is a program that a list of startup entries shows.',
     'Test-PlInventoryFinding', admin=True,
     basis='VERIFIED: the OpenSSH key files and DefaultShell (Microsoft Learn), MITRE ATT&CK T1098.004 and T1505.005; INFERENCE: the Shadow values 2 and 4 (control or view without the user\'s permission)',
     refs=[R_ATT + 'T1098/004/', R_ATT + 'T1505/005/', 'https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration'])
# Sources of PERS-ADS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - streams and hidden files hide programs. described there. [https://attack.mitre.org/techniques/T1564/004/ ;
#   https://attack.mitre.org/techniques/T1564/001/]
# - no source found: older security tools and sync clients keep streams. no source looked up.
pers('PERS-ADS', 'Nothing is hidden in alternate data streams or as hidden program files', 'Medium', ['T1564.004', 'T1564.001'],
     'An NTFS file or folder can hold more streams than the one Explorer shows; malware keeps a program or a script in one and starts it from there. Program files marked hidden and system are left out by Explorer and dir.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1564.004 and T1564.001; INFERENCE: the folders read and the stream names programs write (Zone.Identifier and the like)',
     refs=[R_ATT + 'T1564/004/', R_ATT + 'T1564/001/'])
# Sources of PERS-OFFICE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - STARTUP, XLSTART, Normal.dotm. described there. [https://attack.mitre.org/techniques/T1137/001/ ;
#   https://attack.mitre.org/techniques/T1137/006/]
# - only partly so in 1.34.0: covers what Office loads at start from files. GlobalDotName and a Normal.dotm in the Office
#   program folder are named there and not read by the code. [https://attack.mitre.org/techniques/T1137/001/ ;
#   src\61_hiding.ps1 line 1278]
# - no source found: AccessVBOM, VBAWarnings, Outlook Level, LoadMacroProviderOnBoot. no Microsoft page read for their values;
#   Office is not installed here.
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1137/001/ ; https://attack.mitre.org/techniques/T1137/006/ ;
#   https://attack.mitre.org/techniques/T1137/]
pers('PERS-OFFICE', 'Office loads nothing at start from files, and macros stay in check', 'Medium', ['T1137.001', 'T1137.006', 'T1137'],
     'Word loads every template and add-in in its STARTUP folder, Excel every workbook in XLSTART, and the macros of Normal.dotm, or of the template that GlobalDotName or the program folder of Word puts in its place, run in every document. Macro malware also turns on trust in the VBA object model, or every macro, so its next document needs no click.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1137.001 and T1137.006; INFERENCE: the folders, the Trust Center values (AccessVBOM, VBAWarnings, Outlook Level) and LoadMacroProviderOnBoot',
     refs=[R_ATT + 'T1137/001/', R_ATT + 'T1137/006/'])
# Sources of PERS-EARLYBOOT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - SetupComplete.cmd and ErrorHandler.cmd run as SYSTEM. stated there.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup]
# - only partly so in 1.34.0: SetupComplete.cmd runs after every installation or upgrade. not with OEM product keys, except
#   Enterprise; for a feature update the script is the one /PostOOBE names.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup ;
#   https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-command-line-options]
# - ResetConfig.xml Run elements. four phases with a Path.
#   [https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/resetconfig-xml-reference-s14]
# - wpbbin.exe. names \SystemRoot\System32\wpbbin.exe. [C:\Windows\System32\smss.exe]
# - AlternateShell default cmd.exe. cmd.exe. [registry of the test PC]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1542/001/ ; https://attack.mitre.org/techniques/T1688/ ;
#   https://attack.mitre.org/techniques/T1037/]
# PERS-EARLYBOOT, 1.35.0 (R-528): Windows skips SetupComplete.cmd where an OEM product key was used, except on
# Enterprise (Add a custom script to Windows Setup, Microsoft Learn).
pers('PERS-EARLYBOOT', 'Nothing unexpected runs around the start of Windows', 'High', ['T1542.001', 'T1688', 'T1037'],
     'SetupComplete.cmd and ErrorHandler.cmd run as SYSTEM after an installation (not with the product key of a PC maker, except on Enterprise), SetupConfig.ini names scripts that a feature update runs, Reset this PC runs the scripts ResetConfig.xml names and keeps them through the reset, the firmware can hand Windows a program to run (WPBT), a service added to Safe Mode runs where security tools do not, and a file set to replace a Windows file at the next restart gets past the protection of running files.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: SetupComplete.cmd and ErrorHandler.cmd run with local system permissions (Microsoft Learn, Add a custom script to Windows Setup); WPBT binaries are stored in System32 and run at start (Eclypsium); MITRE ATT&CK T1542.001 and T1688; INFERENCE: the file name wpbbin.exe and which Safe Mode entries are flagged',
     refs=['https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup', 'https://eclypsium.com/research/everyone-gets-a-rootkit/', R_ATT + 'T1542/001/',
           'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/resetconfig-xml-reference-s14'])
# Sources of PERS-EVASION, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: ETWEnabled = 0 or COMPlus_ETWEnabled stops .NET reporting. .NET Framework reads the name; the
#   newer .NET does not have it. [C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll ; https://github.com/dotnet/runtime
#   (clrconfigvalues.h, releases 6.0 and 10.0) ; coreclr.dll 10.0.16]
# - was wrong in 1.34.0: DOTNET_ETWEnabled has the same effect. no runtime looked at reads it. [same files]
# - AMSI providers and their place. same keys. [https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience]
# - no source found: an unsigned provider can let any script through. the page does not say what one provider does to the
#   verdict of the others.
# - filters of EDRSilencer. blocks the traffic of security programs through the filtering platform.
#   [https://github.com/netero1010/EDRSilencer]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1685/]
pers('PERS-EVASION', 'The tools that watch this PC are not blinded', 'High', ['T1685'],
     'ETWEnabled = 0 or the COMPlus_ETWEnabled variable stops .NET Framework programs from reporting to Event Tracing for Windows, which security tools read; an AMSI provider that is not signed sees every script and can let any through; a code integrity policy can keep the drivers of security tools from loading; a persistent network filter (EDRSilencer) cuts a security product off from the network while it keeps running.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1685, and that AMSI providers enroll under HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers with their COM class under HKLM\\SOFTWARE\\Classes\\CLSID (Microsoft Learn, AMSI developer audience); INFERENCE: the ETWEnabled value and variables, and the policy files of App Control; 1.21.0: the persistent filters of EDRSilencer (its source) and how the filtering service stores them (seen on Windows 11 24H2, docs/REVIEW.md)',
     refs=[R_ATT + 'T1685/', 'https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience', 'https://github.com/netero1010/EDRSilencer',
           'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp'])
# Sources of PERS-DLLHIJACK, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - names and programs that load them. wlbsctrl in ikeext.dll, WptsExtensions in WPTaskScheduler.dll, TSMSISrv and TSVIPSrv in
#   SessEnv.dll, cdpsgshims in cdp.dll and cdpsvc.dll, oci in msdtcprx.dll, fxsst in stobject.dll; Windows ships none of them
#   here. [string search of build 26300]
# - was wrong in 1.34.0: wow64log.dll is loaded by every 32-bit program. 26100.712 names system32\wow64log.dll, the two later
#   ones do not. [C:\Windows\WinSxS, wow64.dll 26100.712, 26100.4768, 26100.10248]
# - only partly so in 1.34.0: runs inside the service, as SYSTEM. CDPSvc is LocalService, MSDTC NetworkService; Explorer runs
#   as the user. [service accounts of the test PC ; https://itm4n.github.io/cdpsvc-dll-hijacking/]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1574/001/]
# PERS-DLLHIJACK, 1.35.0 (R-528): not all run as SYSTEM: CDPSvc is LocalService, MSDTC NetworkService and Explorer the
# user (the accounts of the services on 26H2). wow64log.dll is no longer loaded by current 24H2 to 26H2: wow64.dll of
# 26100.712 names it, those of 26100.4768 and 26100.10248 do not.
pers('PERS-DLLHIJACK', 'No phantom DLL waits where a Windows program looks for it', 'High', ['T1574.001'],
     'Some Windows services and programs load a DLL by name that Windows does not ship (wlbsctrl.dll, WptsExtensions.dll, TSMSISrv.dll and others). A file of that name in System32 runs inside the service, with its rights (SYSTEM for several of them), at every start.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1574.001; the DLL names and the programs that load them, from the research each entry of docs/RESEARCH-1.15.md cites',
     refs=[R_ATT + 'T1574/001/', 'https://itm4n.github.io/cdpsvc-dll-hijacking/', 'https://posts.specterops.io/lateral-movement-scm-and-dll-hijacking-primer-d2f61e8ab992', 'https://hijacklibs.net/'])
# Sources of PERS-PIPES, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - names of the four Sigma rules. ids, titles and names agree with the current rules; none of 107 open pipes here matches.
#   [https://github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1559/ ; https://attack.mitre.org/techniques/T1055/]
pers('PERS-PIPES', 'No named pipe of an attack tool is open', 'Critical', ['T1559', 'T1055'],
     'Cobalt Strike, Covenant, PoshC2 and other attack tools talk between their parts through named pipes, under default names that their operators often leave as they are. Such a pipe open now means the tool runs now.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the pipe names of four Sigma rules (SigmaHQ, Detection Rule License 1.1), named with their authors on each item',
     refs=[R_SIGMAPIPES, 'https://github.com/SigmaHQ/Detection-Rule-License'])
# Sources of PERS-MASQUERADE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - only partly so in 1.34.0: folders and parents of the Windows programs. all folders and the three parents agree, but
#   searchindexer.exe and userinit.exe exist in SysWOW64 too. [files and processes of the test PC (26H2)]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1036/005/]
pers('PERS-MASQUERADE', 'No process poses as a Windows program', 'High', ['T1036.005'],
     'Malware names itself svchost.exe or lsass.exe and runs from another folder, takes a name one letter away (scvhost.exe), or starts a copy that the right parent did not start, so that a glance at a process list passes over it.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1036.005; INFERENCE: the folders and parents of the Windows programs, read on Windows 10 22H2',
     refs=[R_ATT + 'T1036/005/'])
# Sources of PERS-REGHIDE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - code kept in registry values. described there. [https://attack.mitre.org/techniques/T1027/011/ ;
#   https://attack.mitre.org/techniques/T1112/]
# - ValleyRAT uses HKCU\Console. binary data below HKCU\Console\0. [https://www.malwarebytes.com/blog/scams/2026/02/huorong]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1027/011/ ; https://attack.mitre.org/techniques/T1112/]
pers('PERS-REGHIDE', 'No program or script is stored in the registry', 'High', ['T1027.011', 'T1112'],
     'Fileless malware keeps its code in a registry value (a program, a program in base64, a script) and starts it with a short command elsewhere, and gives values names with a NUL that regedit cannot show. No file on disk holds it. Binary data among the console settings (HKCU\\Console) is where the remote-access trojan ValleyRAT keeps its settings and plug-ins.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1027.011 and T1112; Splunk and Malwarebytes on ValleyRAT; INFERENCE: the parts of the registry walked and the markers of a program or a script',
     refs=[R_ATT + 'T1027/011/', R_ATT + 'T1112/'])
# Sources of PERS-VULNDRV, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - list, hashes, license. Apache License 2.0. [https://github.com/magicsword-io/LOLDrivers]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1068/ ; https://attack.mitre.org/techniques/T1014/ ;
#   https://attack.mitre.org/techniques/T1543/003/]
pers('PERS-VULNDRV', 'No known vulnerable or malicious driver is installed', 'High', ['T1068', 'T1014', 'T1543.003'],
     'An attacker with administrator rights loads a signed driver with a known flaw to reach the kernel and switch off security tools (bring your own vulnerable driver). Programs that tune hardware install such drivers too, and some of them let any user into the kernel.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the SHA-256 and Authenticode SHA-256 of the known samples in the LOLDrivers list (Apache License 2.0; tools/loldrivers.json says when it was read); the Authenticode hash as AppLocker computes it, compared on this PC',
     refs=[R_LOLD, 'https://github.com/magicsword-io/LOLDrivers', 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules'])
# Sources of PERS-ROOTKIT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - $77 prefix and HKLM\SOFTWARE\$77config. same key; hides by prefix and by that key.
#   [https://docs.bytecode77.com/r77-rootkit/Technical%20Documentation.pdf]
# - test-signing lets drivers signed by anyone load. stated there; Secure Boot blocks the option.
#   [https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1014/ ; https://attack.mitre.org/techniques/T1553/006/]
pers('PERS-ROOTKIT', 'No sign of a rootkit', 'Critical', ['T1014', 'T1553.006'],
     'A rootkit hides processes, files and connections from the programs it has entered. What it cannot hide as easily is that two views disagree: a process that one list shows and another does not, a connection of a process no list shows, a driver that runs without its file, its own configuration key, or a kernel started with its signature checks off.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1014 and T1553.006, the $77 prefix and configuration key of r77 (its project page); INFERENCE: the cross-checks',
     refs=[R_ATT + 'T1014/', 'https://github.com/bytecode77/r77-rootkit', 'https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option'])


# ================================================================ Microsoft Security Baseline pack
# Every setting of the Microsoft Security Baseline for Windows 11 25H2 that the curated checks above do
# not already cover becomes a generated MSB-* check. Settings the curated checks cover are recorded as
# baseline members instead, so baseline compliance counts them once and the "Baseline" profile applies them.
MSB = json.loads((pathlib.Path(__file__).resolve().parent / 'msb_win11_25h2.json').read_text(encoding='ascii'))
R_MSB = MSB['announcement']
R_MSBLIST = MSB['transcription']
MSB_SECPOL = {'Length of password history maintained': 'PasswordHistorySize', 'Minimum password length': 'MinimumPasswordLength',
              'Account lockout threshold': 'LockoutBadCount', 'Account lockout duration': 'LockoutDuration',
              'Reset account lockout counter': 'ResetLockoutCount'}
AUDIT_BITS = {'Success': 1, 'Failure': 2, 'Success and Failure': 3, 'No Auditing': 0}
# The transcription compares most values with "=". Where a different value is documented as stricter, a
# machine hardened beyond the baseline (CIS, STIG) must pass, and the Baseline profile must not lower it.
# Keys are (registry path, value name) in upper case. 'eff' corrects a transcribed Windows default.
R_SMBHARD = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening'
R_DGCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceguard'
R_RPCPRINT = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print'
R_SMBRATE = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/configure-smb-authentication-rate-limiter'
R_BLCFGCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp'
R_SYSTEMCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system'
R_INKCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsinkworkspace'
R_LAPSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp'
R_IECSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer'
R_FWCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp'
MSB_ACCEPT = {
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\LANMANSERVER', 'MINSMB2DIALECT'):
        {'cmp': 'ge', 'why': 'A higher minimum SMB dialect (3.1.1 = 785) is stricter than the baseline minimum 3.0 (768).', 'ref': R_SMBHARD},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\LANMANWORKSTATION', 'MINSMB2DIALECT'):
        {'cmp': 'ge', 'why': 'A higher minimum SMB dialect (3.1.1 = 785) is stricter than the baseline minimum 3.0 (768).', 'ref': R_SMBHARD},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\LANMANWORKSTATION', 'REQUIREENCRYPTION'):
        {'cmp': 'in', 'ok': [0, 1], 'why': 'Microsoft sets "Require Encryption" to Disabled; requiring SMB client encryption (1) is stricter.', 'ref': R_SMBHARD},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWSINKWORKSPACE', 'ALLOWWINDOWSINKWORKSPACE'):
        {'cmp': 'le', 'eff': 2, 'why': '0 turns Ink Workspace off, which is stricter than 1 (on, not above the lock screen); the Windows default is 2 (on above the lock screen), not 1 as transcribed.', 'ref': R_INKCSP},
    ('HKLM\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\SYSTEM', 'CONSENTPROMPTBEHAVIORENHANCEDADMIN'):
        # 1.35.0 (R-447): only 1 passes. Until then 2 did as well, "the value of the 25H2 baseline", and that was wrong: the
        # 24H2 and 25H2 policy files both have 1, and only the transcription has 2, which asks for a click and no credentials.
        {'cmp': 'eq', 'rec': 1, 'eff': 1, 'why': 'Microsoft\'s 24H2, 25H2 and 26H2 baselines set 1, prompt for credentials on the secure desktop, which is also the Policy CSP default; the 2 of the transcription only asks for consent, which is weaker.', 'ref': R_BASE26POST},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS', 'SECUREPROTOCOLS'):
        # Decision (1.35.0, R-448): hardening writes 10240 from Windows 11 on, not only from 26H2. TLS 1.3 is there since
        # build 22000 (Schannel page), and 2560 switches the obsolete TLS 1.1 on. A PC with 2560 still passes: it follows 25H2.
        {'cmp': 'in', 'ok': [2560, 10240], 'recRules': [{'minBuild': 22000, 'rec': 10240, 'ok': [2560, 10240]}], 'why': 'The 26H2 baseline changes "Turn off encryption support" to TLS 1.2 and TLS 1.3 (10240, 0x2800, per inetres.admx), because TLS 1.1 is obsolete; 25H2 sets TLS 1.1 and 1.2 (2560).', 'ref': R_BASE26POST},
    # 1.33.0: values the vendor pages describe as stricter than the one of the baseline. Before, a PC set stricter failed
    # and the plan offered the weaker value.
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER\\WINDOWS DEFENDER EXPLOIT GUARD\\ASR\\RULES', 'D1E49AAC-8F56-4280-B9BA-993A6D77406C'):
        {'cmp': 'in', 'ok': [1, 2], 'why': '1 blocks what 2, audit mode, only records.', 'ref': R_ASR},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\RPC', 'RESTRICTREMOTECLIENTS'):
        {'cmp': 'in', 'ok': [1, 2], 'why': '2 refuses clients that are not authenticated without exceptions, 1 lets interfaces ask for an exception.', 'ref': R_RPCCSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEGUARD', 'REQUIREPLATFORMSECURITYFEATURES'):
        {'cmp': 'in', 'ok': [1, 3], 'why': '3 asks for Secure Boot and DMA protection, 1 for Secure Boot only.', 'ref': R_DGCSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\PRINTERS', 'COPYFILESPOLICY'):
        {'cmp': 'in', 'ok': [0, 1], 'why': '0 allows no queue-specific files at all, 1 color profiles only.', 'ref': R_PRINTERSCSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\PRINTERS\\RPC', 'RPCAUTHENTICATION'):
        {'cmp': 'in', 'ok': [0, 1], 'why': '1 always authenticates the connection to the print server, 0 is the default, which does so in a domain; 2 never does.', 'ref': R_RPCPRINT},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\PRINTERS\\RPC', 'FORCEKERBEROSFORRPC'):
        {'cmp': 'in', 'ok': [0, 1], 'why': '1 takes Kerberos only, 0 also NTLM.', 'ref': R_RPCPRINT},
    ('HKLM\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON', 'SCREMOVEOPTION'):
        {'cmp': 'in', 'ok': [1, 2], 'why': '2 signs the user out when the smart card is removed, 1 locks the PC.', 'ref': R_LSPCSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\LANMANSERVER', 'INVALIDAUTHENTICATIONDELAYTIMEINMS'):
        {'cmp': 'ge', 'why': 'A longer delay after a failed sign-in (up to 10000) slows password guessing more.', 'ref': R_SMBRATE},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\FVE', 'RDVDENYCROSSORG'):
        {'cmp': 'in', 'ok': [0, 1], 'why': '1 also denies writing to removable drives that another organization encrypted.', 'ref': R_BLCFGCSP},
    ('HKLM\\SYSTEM\\CURRENTCONTROLSET\\POLICIES\\EARLYLAUNCH', 'DRIVERLOADPOLICY'):
        {'cmp': 'in', 'ok': [1, 3, 8], 'why': '8 starts good drivers only and 1 good and unknown ones, while 3 also starts bad ones that Windows needs to boot (the numbers are in EarlyLaunchAM.admx).', 'ref': R_SYSTEMCSP},
    # 1.35.0 (R-449): more of the same, found by comparing every item with its policy page. Each of these PCs failed, and
    # the plan would have written the weaker value.
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER', 'DISABLELOCALADMINMERGE'):
        {'cmp': 'in', 'ok': [0, 1], 'why': '1 ignores the exclusions that local administrators add, which Microsoft\'s Intune baseline asks for; 0 leaves them in force.', 'ref': R_MSBINTUNE},
    ('HKLM\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES\\LAPS', 'BACKUPDIRECTORY'):
        {'cmp': 'in', 'ok': [1, 2], 'why': '1 backs the password up to Microsoft Entra ID, 2 to Active Directory; a PC joined to both may use either.', 'ref': R_LAPSCSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS\\ZONES\\3', '1A00'):
        {'cmp': 'in', 'ok': [65536, 196608], 'why': '196608 never sends the user name and password (anonymous logon), 65536 asks for them.', 'ref': R_IECSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS\\ZONES\\3', '1806'):
        {'cmp': 'in', 'ok': [1, 3], 'why': '3 never starts such files, 1 asks first.', 'ref': R_IECSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS\\ZONES\\1', '1C00'):
        {'cmp': 'in', 'ok': [65536, 0], 'why': '0 turns Java off, 65536 runs it with high safety.', 'ref': R_IECSP},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS\\ZONES\\2', '1C00'):
        {'cmp': 'in', 'ok': [65536, 0], 'why': '0 turns Java off, 65536 runs it with high safety.', 'ref': R_IECSP},
}
for _prof in ('DOMAIN', 'PRIVATE', 'PUBLIC'):
    MSB_ACCEPT[('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWSFIREWALL\\%sPROFILE' % _prof, 'DEFAULTOUTBOUNDACTION')] = {
        'cmp': 'in', 'ok': [0, 1], 'why': '1 blocks outbound connections that no rule allows, 0 allows them.', 'ref': R_FWCSP}
MSB_ACCEPT_USED = set()
# What Windows does while the setting is not configured, where the transcription says otherwise (1.34.0). None: it
# depends on the release, so the check names no value. Read in the explanation of each policy in the ADML files of
# Windows 11 26H2; SMB signing in the SMB signing page (required by default from 24H2 on, see NET-SMBSIGNCLI).
MSB_EFF = {'11009': 1, '10680': 3, '10690': 1, '10691': 1, '10210': None, '10212': None}
# 1.35.0 (R-450), each with where the right default is written or was read. These defaults are only shown: a baseline check
# passes when the value is set (requireSet).
MSB_EFF.update({
    '10501': 1, '10515': 1, '10529': 1,  # the firewall is on: Firewall CSP, and Get-NetFirewallProfile on 26H2
    '10537': 1, '10538': 1,  # local rules count: Firewall CSP, and AllowLocalFirewallRules is True on 26H2
    '10687': 0,  # no convenience PIN for domain users: CredentialProviders.adml, "If you disable or don't configure"
    '10697': 1,  # clients act as "Authenticated" when nothing is set: RPC.adml
    '10714': 0, '10723': 0,  # remote mailslots: Get-SmbServerConfiguration and Get-SmbClientConfiguration say False on 26H2
    '10762': 0,  # "By default, administrator accounts are not displayed": CredUI.adml
    '10763': 20480, '10764': 20480, '10765': 20480,  # Get-WinEvent -ListLog on 26H2; 4096 was the size of old releases
    '10971': 0,  # encrypted files are not indexed: Policy CSP Search
    '11036': 0,  # protection during setup is not on: Defender CSP, OobeEnableRtpAndSigUpdate
})
# Items that Microsoft's file deletes instead of writing (**del.): not set is what the baseline leaves behind. Asking for a
# written 0, as the transcription reads, failed every PC that really has the baseline (1.35.0, R-451).
MSB_ABSENT_OK = {'11006'}
# Settings that count after a restart only. Without this the report called them done at once, while PLAT-HVCI and PLAT-CG,
# the same features, asked for the restart (1.35.0, R-452). SMB 1.0 (the SMBv1 page), virtualization-based security,
# memory integrity, Credential Guard, kernel stack protection (their Learn pages), RPC (RPC.adml), mailslots (LanmanServer.adml).
MSB_REBOOT = {'10621', '10622', '10672', '10673', '10674', '10697', '10698', '10714'}
MSB_EFF_USED = set()
# Baseline values that are REG_SZ although they look like numbers, as the registry.pol and GptTmpl.inf files of the
# baseline package say. All other numbers of the baseline are REG_DWORD there. The package does not hold five of them:
# EnableScriptBlockInvocationLogging (REG_DWORD in PowerShellExecutionPolicy.admx) and the Start value of the four Xbox
# services (REG_DWORD, as for every service).
R_SCT = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319'
MSB_TEXT_RE = re.compile(r'^HKLM\\(?:SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\ScRemoveOption'
                         r'|SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Main\\FeatureControl\\FEATURE_.+'
                         r'|SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules\\.+)$', re.IGNORECASE)
# The transcription writes ">=" for these two, which a value that turns the protection off or down satisfies.
# Only the recommended value passes. Key: HardeningKitty id; value: what the other values mean, and the source.
R_PUACSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender#puaprotection'
MSB_EXACT = {
    '10998': ('Only 0 passes: the value turns the feature off, so 1 disables block at first sight, although the transcription accepts any value from 0 up.', R_MPPREF),
    '10972': ('Only 1 passes: 2 is audit mode, which records potentially unwanted apps and lets them run, although the transcription accepts any value from 1 up.', R_PUACSP),
}
MSB_EXACT_USED = set()
# Values a baseline item accepts on some releases only (recRules on the generated target). The Windows 10 22H2
# baseline sends safe samples (1); the Windows 11 25H2 baseline sends all samples (3), which Windows 10 also offers.
MSB_REC_RULES = {
    '10974': ([{'maxBuild': 19045, 'rec': 1, 'ok': [1, 3],
                'why': 'The Windows 10 22H2 security baseline sends safe samples (1); sending all samples (3), as the Windows 11 baseline does, is accepted too.'}],
              'INFERENCE: the Windows 10 22H2 security baseline as transcribed by HardeningKitty sets Send safe samples (1); Policy CSP Defender offers 3 from Windows 10 1507',
              'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724'),
}
MSB_REC_RULES_USED = set()
BASELINE_KEYS = {}
# A holder the 25H2 baseline added (R_BASE25), and Windows 11 26H2 has by default: older releases are not asked for it.
MSB_SPOOLER_HOLDER = 'RESTRICTED SERVICES\\PrintSpoolerService'
# =========================================================== LOCK
# Switches that close a whole way of starting code instead of watching it. Each one costs compatibility, so none
# is part of a profile: the default state reads as Info ("not locked"), and the Hardened box turns one on.
# docs/RESEARCH-1.10.md has the research, including what a lock on registry keys can and cannot do.
R_ADMXLOGON = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon'
R_ADMXEXPLORER = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer'
R_ADMXREMOVABLE = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage'
R_M365BASELINE = 'https://techcommunity.microsoft.com/t5/microsoft-security-baselines/security-baseline-for-m365-apps-for-enterprise-v2306/ba-p/3858702'
POL_EXPLORER = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
POL_REMOVABLE = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices'
# Sources of LOCK-RUNLIST, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Explorer still honours both values. the restriction table holds both names and explorer.exe skips the Run key when the
#   restriction is set. [explorer.exe, runonce.exe and windows.storage.dll of the test PC (26100.10248)]
# - names, key, type. agree. [C:\Windows\PolicyDefinitions\Logon.admx]
# - OneDrive and the Windows Security icon stop. SecurityHealth in HKLM Run, OneDrive in HKCU Run. [Run keys of the test PC]
chk('LOCK-RUNLIST', 'LOCK', 'Run keys are not processed at sign-in', 'Medium', ['T1547.001'],
    'The Run keys are where most commodity malware registers itself, because a program needs no rights to write the one of its user. With this policy Explorer ignores both Run lists, so an entry there starts nothing.',
    'DisableLocalMachineRun = 1 and DisableCurrentUserRun = 1 ("Do not process the legacy run list")', 'Not set: the Run keys are processed', 'High',
    'Everything that starts from a Run key stops starting at sign-in: OneDrive, the Windows Security tray icon, updaters and most tray programs. Services, scheduled tasks and the Startup folder are not affected.', N,
    targets=[reg('HKLM\\' + POL_EXPLORER, 'DisableLocalMachineRun', 1, eff=None, absentStatus='Info'),
             reg('HKCU\\' + POL_EXPLORER, 'DisableCurrentUserRun', 1, eff=None, absentStatus='Info')],
    basis='VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Explorer on Windows 10 and 11 still honours it (the policy text names the run lists of Windows Vista and earlier)',
    refs=[R_ADMXLOGON])
# Sources of LOCK-RUNONCE, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Windows still honours both values. both programs ask for the RunOnce restrictions and skip the key when set.
#   [explorer.exe, runonce.exe and windows.storage.dll of the test PC (26100.10248)]
# - names, key, type. agree. [C:\Windows\PolicyDefinitions\Logon.admx]
chk('LOCK-RUNONCE', 'LOCK', 'RunOnce keys are not processed', 'Low', ['T1547.001'],
    'A RunOnce entry runs one time at the next sign-in or start and then deletes itself, which makes it a quiet way to run something after a restart. With this policy Windows ignores both RunOnce lists.',
    'DisableLocalMachineRunOnce = 1 and DisableCurrentUserRunOnce = 1 ("Do not process the run once list")', 'Not set: the RunOnce keys are processed', 'High',
    'Installers and updates that finish their work after a restart through RunOnce do not complete. Turn the lock off before installing software or drivers.', N,
    targets=[reg('HKLM\\' + POL_EXPLORER, 'DisableLocalMachineRunOnce', 1, eff=None, absentStatus='Info'),
             reg('HKCU\\' + POL_EXPLORER, 'DisableCurrentUserRunOnce', 1, eff=None, absentStatus='Info')],
    basis='VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Windows 10 and 11 still honour it',
    refs=[R_ADMXLOGON])
# Sources of LOCK-SHELLEXT, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - path, value name, type, 1 = on. policy writes EnforceShellExtensionSecurity under the user Policies\Explorer key.
#   [C:\Windows\PolicyDefinitions\WindowsExplorer.admx]
# - was wrong in 1.34.0: Explorer then runs approved extensions only. no program or DLL holds the value name, only the
#   ADMX/ADML files do; the restriction table in windows.storage.dll has the other Explorer policies and not this one. [string
#   search of 9,904 files of build 26300 (System32, SysWOW64, SystemApps, ShellComponents, ShellExperiences) and of the WinSxS
#   copies of shell32, windows.storage and explorer from 26100.1742 on]
# - per-user approved list can be written without administrator rights. the user has full control. [registry ACL of
#   HKCU\Software\Microsoft\Windows\CurrentVersion\Shell Extensions on the test PC]
# - policy still documented. listed for Pro, Enterprise and Education, with no note that it stopped working.
#   [https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer]
# LOCK-SHELLEXT, finding of 1.35.0 (R-473): on Windows 11 24H2 to 26H2 nothing reads EnforceShellExtensionSecurity. Proof: a
# search of 9,904 program files of build 26300 finds the name in the policy files only, while windows.storage.dll holds the
# names of the other Explorer policies. The lock was written, passed, and locked nothing.
# Decision: it no longer applies there, and says why. Not tried on 23H2 and Windows 10, where the policy page still has it.
# 1.36.0 (R-569): the same on Windows 10 22H2 (19045.6466). The name is in the policy file only, in none of 8,104 program
# files. 2004 to 22H2 share their files. Not tried on 1909 and earlier.
chk('LOCK-SHELLEXT', 'LOCK', 'Explorer loads approved shell extensions only', 'Low', ['T1546.015'],
    'A shell extension is a DLL that Explorer loads into itself for menus, icons and property sheets. With this policy Explorer runs only the extensions on the approved lists of the computer and of the user.',
    'EnforceShellExtensionSecurity = 1 ("Allow only per user or approved shell extensions")', 'Not set: any registered shell extension is loaded', 'Medium',
    'Menu entries, icon overlays and property pages of software that did not put itself on an approved list disappear from Explorer. The per-user list can be written without administrator rights, so this stops extensions registered for the whole computer, not ones a program adds for its own user.', N,
    targets=[reg('HKCU\\' + POL_EXPLORER, 'EnforceShellExtensionSecurity', 1, eff=None, absentStatus='Info')],
    applies={'maxBuild': 22631, 'why': 'No program of Windows 11 24H2 and later reads this policy, so it would lock nothing.',
             'win10': {'maxBuild': 18363, 'why': 'No program of Windows 10 2004 and later reads this policy, so it would lock nothing.'}},
    basis='VERIFIED: the policy, its value name, its key and the two approved lists, per the Policy CSP page', refs=[R_ADMXEXPLORER])
# Sources of LOCK-OFFICEADDINS, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - NoTBPromptUnsignedAddin for Excel and PowerPoint. HKCU, 16.0\excel\security and 16.0\powerpoint\security, DWORD 1.
#   [https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/V-223337 and /V-223384]
# - no source found: RequireAddinSig for Excel and PowerPoint. V-223336 and V-223383 are other rules; no source opened gives
#   this value.
# - was wrong in 1.34.0: works with every Office 2016 or later. Microsoft 365 Apps for business, Business Standard and Premium
#   take policies for web apps and privacy only.
#   [https://learn.microsoft.com/en-us/office365/servicedescriptions/office-applications-service-description/office-applications-service-description]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1137/006/]
chk('LOCK-OFFICEADDINS', 'LOCK', 'Office loads signed add-ins from trusted publishers only', 'Medium', ['T1137.006'],
    'An Office add-in is code that Word, Excel or PowerPoint load at every start. By default Office does not check who signed it. With this policy an add-in must be signed by a publisher on the trusted list or it is not loaded.',
    'RequireAddinSig = 1 and NoTBPromptUnsignedAddin = 1 for Word, Excel and PowerPoint ("Require that application add-ins are signed by Trusted Publisher", and block the others without asking)', 'Not set: add-ins are loaded without a signature check', 'High',
    'Add-ins without a signature, or signed by a publisher that is not trusted on this PC, stop loading, without a prompt to enable them; the publisher has to be trusted first.', N,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, name, 1, eff=None, absentStatus='Info')
             for app in OFFICE_APPS for name in ('RequireAddinSig', 'NoTBPromptUnsignedAddin')],
    applies={'requiresFn': 'Test-PlOfficePolicies', 'requiresText': NO_OFFICE},
    basis='VERIFIED: both policies are part of the Microsoft 365 Apps security baseline (read from an audit file of that baseline), and the DISA STIGs give their key under 16.0\\<app>\\Security (Word 2016 V-71059 and V-71063; Microsoft 365 Apps V-223337 and V-223384 for Excel and PowerPoint). INFERENCE: the key of RequireAddinSig for Excel and PowerPoint, by the pattern of Word',
    refs=[R_M365BASELINE, R_STIG365 + 'V-223337', R_STIG365 + 'V-223384'])
# Sources of LOCK-WSL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - AllowWSL = 0 turns WSL off for all users. same; read by wslservice.exe.
#   [https://raw.githubusercontent.com/microsoft/WSL/master/intune/WSL.admx ;
#   https://learn.microsoft.com/en-us/windows/wsl/intune]
# - no source found: turning it off stops every use of WSL. containers have a policy of their own (Allow WSL container).
#   [https://learn.microsoft.com/en-us/windows/wsl/intune]
# - the WSL that is part of Windows does not read it. only files under Program Files\WSL hold AllowWSL; Learn does not limit
#   the setting to the Store version. [string search of build 26300]
# - ATT&CK ids fit and exist (version 20). technique page describes this method; active.
#   [https://attack.mitre.org/techniques/T1202/ ; https://attack.mitre.org/techniques/T1564/006/]
# LOCK-WSL, 1.35.0 (R-528): Linux containers of WSL 3 have a policy of their own (Allow WSL container, Intune settings
# for WSL). Whether AllowWSL = 0 stops them too is not documented, so the text names distributions only.
chk('LOCK-WSL', 'LOCK', 'WSL is off', 'Low', ['T1202', 'T1564.006'],
    'WSL runs a Linux system beside Windows, where Windows security tools see little of what it does. On a PC that does not need it, the lock keeps its distributions from starting. Linux containers of WSL have a policy of their own, AllowWSLContainer.',
    'AllowWSL = 0', 'Not configured: WSL allowed', 'High',
    'No WSL distribution starts: Docker Desktop with the WSL engine, remote development in WSL and every Linux tool in WSL stop until the lock is turned off.', N,
    targets=[reg(WSL_POL, 'AllowWSL', 0, eff=None, absentStatus='Info')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL, DWORD 1 allowed, 0 disabled; read by WSL from the Store only)', refs=[R_WSLPOL, R_WSLADMX])
# Sources of LOCK-USBEXEC, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Deny_Execute under the removable disk class, applies after a restart. key, value and restart note agree; ntoskrnl.exe and
#   volmgr.sys hold the value name. [C:\Windows\PolicyDefinitions\RemovableStorage.admx;
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage]
# - was wrong in 1.34.0: scripts do not start from the drive. the execute right concerns native code; for scripts it depends
#   on the interpreter. [https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants]
# LOCK-USBEXEC, 1.35.0 (R-528): the text said that scripts do not start either. The right to execute concerns
# programs; a script host opens a script by reading it (File access rights constants, Microsoft Learn). Not tried
# here, the test PC has no USB drive, so the text no longer claims it.
chk('LOCK-USBEXEC', 'LOCK', 'Programs cannot be started from removable disks', 'Medium', ['T1091'],
    'A USB drive or memory card is a way to bring a program onto a PC past every download check. With this policy Windows denies execute access on removable disks, so programs there can be read and copied and not run. A script can still be read by a script host.',
    'Removable Disks: Deny execute access (Deny_Execute = 1)', 'Not set: programs run from removable disks', 'Medium',
    'Portable programs and installers do not start from USB drives and memory cards until they are copied to the PC. Applies after a restart.', N,
    targets=[reg(POL_REMOVABLE + r'\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute', 1, eff=None, absentStatus='Info')], reboot=True,
    basis='VERIFIED: the policy, its value name and its key, per the Policy CSP page, which also says a change of access rights applies at restart', refs=[R_ADMXREMOVABLE])
# Sources of LOCK-USBALL, checked claim by claim on 2026-12-23 (1.35.0, R-528):
# - Deny_All, key, precedence, restart. agree; it wins over the policies for single classes.
#   [C:\Windows\PolicyDefinitions\RemovableStorage.admx and .adml]
# - only partly so in 1.34.0: Windows denies access to every class. only these two DLLs hold Deny_All, and the service text
#   says it enforces group policy for removable storage. [wpdbusenum.dll, wpd_ci.dll and the description of the service
#   WPDBusEnum on the test PC]
# LOCK-USBALL, 1.35.0 (R-528): the lock is the work of the Portable Device Enumerator service: only wpdbusenum.dll and
# wpd_ci.dll hold Deny_All, and the text of the service says it enforces group policy for removable storage. With the
# service disabled the lock probably does nothing (inferred from the files, not tried).
chk('LOCK-USBALL', 'LOCK', 'All removable storage is blocked', 'Medium', ['T1091', 'T1052.001'],
    'Removable storage carries files in and data out without touching the network. With this policy Windows denies read and write access to every class of removable storage.',
    'All Removable Storage classes: Deny all access (Deny_All = 1)', 'Not set: removable storage is usable', 'High',
    'USB drives, memory cards, phones in file transfer mode, CD and DVD drives cannot be read or written by anyone on this PC. Applies after a restart. The service Portable Device Enumerator (WPDBusEnum) enforces it: do not disable that service.', N,
    targets=[reg(POL_REMOVABLE, 'Deny_All', 1, eff=None, absentStatus='Info')], reboot=True,
    basis='VERIFIED: the policy, its value name and its key, per the Policy CSP page', refs=[R_ADMXREMOVABLE])

BASELINE_EVAL = []
BASELINE_SKIPPED = []


def target_key(t):
    k = t['kind']
    if k == 'Registry': return 'Registry|%s|%s' % (t['path'].upper(), t['name'].upper())
    if k == 'Audit': return 'Audit|' + t['guid'].upper()
    if k == 'SecPol': return 'SecPol|' + t['key'].upper()
    if k == 'Service': return 'Service|' + t['name'].upper()
    if k == 'MpAsr': return 'MpAsr|' + t['id'].upper()
    return None


def msb_num(v):
    v = (v or '').strip()
    if v.lstrip('-').isdigit(): return int(v)
    return None


# Settings of the baseline that only newer Windows releases have. On an older release nothing reads the value, so
# a check for it would pass after hardening without protecting anything: there it does not apply. How the list was
# made is in docs/RESEARCH-1.6.md: the baselines of every release from Windows 10 2004 to Windows 11 25H2 were
# compared, and each setting that first appears in a Windows 11 baseline and is in no Windows 10 baseline was
# looked up. Only settings with a source are listed; the rest are named in that document as not verified.
# 22000 is Windows 11 21H2, 22621 is 22H2, 26100 is 24H2; 17763 is Windows 10 1809.
R_CSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-'
R_PRINTRPC = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print'
R_KSS = 'https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection'
POL_SYS = r'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'
PKINIT = ['PKINITHashAlgorithmConfigurationEnabled', 'PKINITSHA1', 'PKINITSHA256', 'PKINITSHA384', 'PKINITSHA512']
MSB_FIRST_BUILD = [
    (r'HKLM\Software\Policies\Microsoft\Windows\LanmanServer',
     ['AuditClientDoesNotSupportEncryption', 'AuditClientDoesNotSupportSigning', 'AuditInsecureGuestLogon', 'EnableAuthRateLimiter', 'InvalidAuthenticationDelayTimeInMs', 'MaxSmb2Dialect', 'MinSmb2Dialect'],
     26100, 'VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later', R_CSP + 'lanmanserver'),
    (r'HKLM\Software\Policies\Microsoft\Windows\Bowser', ['EnableMailslots'],
     26100, 'VERIFIED: Policy CSP LanmanServer EnableMailslots, Windows 11, version 24H2 and later', R_CSP + 'lanmanserver'),
    (r'HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation',
     ['AuditInsecureGuestLogon', 'AuditServerDoesNotSupportEncryption', 'AuditServerDoesNotSupportSigning', 'MaxSmb2Dialect', 'MinSmb2Dialect', 'RequireEncryption'],
     26100, 'VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later', R_CSP + 'lanmanworkstation'),
    (r'HKLM\Software\Policies\Microsoft\Windows\NetworkProvider', ['EnableMailslots'],
     26100, 'VERIFIED: Policy CSP LanmanWorkstation EnableMailslots, Windows 11, version 24H2 and later', R_CSP + 'lanmanworkstation'),
    (POL_SYS, ['ConsentPromptBehaviorEnhancedAdmin'],
     26100, 'INFERENCE: a setting of administrator protection, which the Policy CSP lists for build 26100 (preview)', R_CSP + 'localpoliciessecurityoptions'),
    (POL_SYS, ['EnableMPR'],
     22621, 'VERIFIED: Policy CSP WindowsLogon EnableMPRNotifications, Windows 11, version 22H2 and later', R_CSP + 'windowslogon'),
    (r'HKLM\Software\Policies\Microsoft\Windows\WTDS\Components', ['NotifyMalicious', 'NotifyPasswordReuse', 'NotifyUnsafeApp', 'ServiceEnabled'],
     22621, 'VERIFIED: Policy CSP WebThreatDefense, Windows 11, version 22H2 and later', R_CSP + 'webthreatdefense'),
    (POL_SYS + r'\Kerberos\Parameters', PKINIT,
     22621, 'VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later', R_CSP + 'kerberos'),
    (POL_SYS + r'\KDC\Parameters', PKINIT,
     22621, 'INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later', R_CSP + 'kerberos'),
    (r'HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC', ['RpcUseNamedPipeProtocol', 'RpcAuthentication', 'RpcProtocols', 'ForceKerberosForRpc', 'RpcTcpPort'],
     22621, 'VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)', R_PRINTRPC),
    (r'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', ['ConfigureKernelShadowStacksLaunch'],
     22621, 'VERIFIED: Kernel-mode Hardware-enforced Stack Protection needs the Windows 11 2022 update or newer', R_KSS),
    (r'HKLM\Software\Policies\Microsoft\Windows\System', ['AllowCustomSSPsAPs'],
     22621, 'VERIFIED: LocalSecurityAuthority Policy CSP, AllowCustomSSPsAPs: Windows 11, version 22H2 [10.0.22621] and later', R_CSP + 'lsa'),
    (r'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient', ['EnableNetbios'],
     22621, 'VERIFIED: Microsoft Networking blog, a setting of the Windows 11 DNS client brought in with the Insider builds of April 2022, after Windows 11 21H2 (22000) was released; Policy CSP ADMX_DnsClient lists DNS_Netbios for Windows Insider Preview only; INFERENCE: from Windows 11 22H2, the first release whose ADMX has it', R_NBNS),
    (r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', ['BackupDirectory', 'ADBackupDSRMPassword', 'ADPasswordEncryptionEnabled'],
     17763, 'VERIFIED: Windows LAPS overview: Windows 10 and Windows Server 2019 from the update of April 11, 2023 on (see MSB_CONDITIONS for the update)', R_LAPS),
    (r'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy', ['LetAppsActivateWithVoiceAboveLock'],
     18362, 'VERIFIED: Policy CSP Privacy LetAppsActivateWithVoiceAboveLock, Windows 10 1903 and later', R_CSP + 'privacy'),
    (r'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR', ['ExploitGuard_ASR_Rules'],
     16299, 'VERIFIED: supportedOn of ExploitGuard_ASR_Rules in WindowsDefender.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1709"; Policy CSP Defender AttackSurfaceReductionRules', R_DEFCSP),
    (r'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection', ['EnableNetworkProtection'],
     16299, 'VERIFIED: supportedOn of ExploitGuard_EnableNetworkProtection in WindowsDefender.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1709"; Policy CSP Defender EnableNetworkProtection', R_DEFCSP),
    (r'HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation', ['AllowProtectedCreds'],
     15063, 'VERIFIED: supportedOn of AllowProtectedCreds in CredSsp.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1703" (the Policy CSP, which sets it by MDM, lists 1803)', R_CSP + 'credentialsdelegation'),
    (r'HKLM\Software\Policies\Microsoft\FVE', ['DisableExternalDMAUnderLock'],
     15063, 'VERIFIED: supportedOn of DisableExternalDMAUnderLock_Name in VolumeEncryption.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1703"; the BitLocker settings page lists it as a Group Policy setting with no CSP', 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure'),
    (r'HKLM\Software\Policies\Microsoft\Internet Explorer\Main', ['DisableInternetExplorerLaunchViaCOM'],
     26100, 'VERIFIED: added to Windows 11 24H2 with the update of August 29, 2025 (KB5064081); Windows 10 has no such policy', 'https://support.microsoft.com/help/5064081'),
]

# Conditions other than the first build, by baseline item: the edition, or the monthly update that brought the
# setting (minUpdate: the first build and revision per release; a release not listed and older than the newest
# one listed never received it). Revisions are those of the updates' release notes.
_LAPS_2023_04 = {'date': '2023-04-11', 'builds': [
    {'build': 17763, 'ubr': 4252, 'kb': 'KB5025229'}, {'build': 19042, 'ubr': 2846, 'kb': 'KB5025221'},
    {'build': 19044, 'ubr': 2846, 'kb': 'KB5025221'}, {'build': 19045, 'ubr': 2846, 'kb': 'KB5025221'},
    {'build': 20348, 'ubr': 1668, 'kb': 'KB5025230'}, {'build': 22000, 'ubr': 1817, 'kb': 'KB5025224'},
    {'build': 22621, 'ubr': 1555, 'kb': 'KB5025239'}]}
_LAPS_WHY = ('VERIFIED: Windows LAPS overview and the April 11, 2023 release notes (Windows LAPS arrived with that update; '
             '20H2 and 21H1 Enterprise were the only Windows 10 releases left out)')
_ENT_EDU = ['Enterprise', 'Education', 'LTSC']
R_SMB1DEF = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows'
R_SVCGUIDE = 'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'
MSB_CONDITIONS = {
    # Active Directory settings: outside a domain BackupDirectory = 2 has nowhere to back up to, and one value under
    # the LAPS policy key hides the other places Windows LAPS is configured in (1.34.0).
    '10701': ({'domainJoined': True, 'minUpdate': _LAPS_2023_04}, _LAPS_WHY, R_LAPS),
    # The DSRM password exists on domain controllers only: "no effect unless the managed device is a domain controller"
    # (LAPS.adml). A PC of the domain failed until 1.35.0 (R-453). NTDS is the service of a domain controller.
    '10702': ({'service': 'NTDS', 'requiresText': 'The Active Directory service (NTDS) is not installed on this PC. Only a domain controller has a Directory Services Restore Mode password.', 'minUpdate': _LAPS_2023_04}, _LAPS_WHY, R_LAPS),
    '10703': ({'domainJoined': True, 'minUpdate': _LAPS_2023_04}, _LAPS_WHY, R_LAPS),
    '10003': ({'minUpdate': {'date': '2022-10-11', 'builds': [
        {'build': 14393, 'ubr': 5427, 'kb': 'KB5018411'},
        {'build': 17763, 'ubr': 3532, 'kb': 'KB5018419'}, {'build': 19042, 'ubr': 2130, 'kb': 'KB5018410'},
        {'build': 19043, 'ubr': 2130, 'kb': 'KB5018410'}, {'build': 19044, 'ubr': 2130, 'kb': 'KB5018410'},
        {'build': 19045, 'ubr': 2130, 'kb': 'KB5018410'}, {'build': 20348, 'ubr': 1129, 'kb': 'KB5018421'},
        {'build': 22000, 'ubr': 1098, 'kb': 'KB5018418'}, {'build': 22621, 'ubr': 674, 'kb': 'KB5018427'}]}},
        'VERIFIED: KB5020282 (account lockout for the built-in Administrator, from the updates of October 11, 2022)',
        'https://support.microsoft.com/help/5020282'),
    '10667': ({'minUpdate': {'date': '2021-09-14', 'builds': [
        {'build': 17763, 'ubr': 2183, 'kb': 'KB5005568'}, {'build': 19041, 'ubr': 1237, 'kb': 'KB5005565'},
        {'build': 19042, 'ubr': 1237, 'kb': 'KB5005565'}, {'build': 19043, 'ubr': 1237, 'kb': 'KB5005565'}]}},
        'VERIFIED: the Windows 10 22H2 security baseline (setting added in September 2021); INFERENCE: the update of September 14, 2021',
        'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724'),
    '10932': ({'minUpdate': {'date': '2025-08-29', 'builds': [{'build': 26100, 'ubr': 5074, 'kb': 'KB5064081'}]}},
        'VERIFIED: KB5064081 (24H2 revision 5074 adds the policy)', 'https://support.microsoft.com/help/5064081'),
    # Windows 11 24H2 brought it as a policy, and the updates of September 9, 2025 brought it to Windows 10 as well (1.36.0,
    # R-568). On Windows 10 22H2 (19045.6466) LanmanServer.admx has the policy and srv2.sys reads it under this key; the
    # audits of encryption and guest sign-ins, which 24H2 brought with it, are in neither.
    '10711': ({'win10': {'minUpdate': {'date': '2025-09-09', 'builds': [
        {'build': 14393, 'ubr': 8422, 'kb': 'KB5065427'}, {'build': 17763, 'ubr': 7792, 'kb': 'KB5065428'},
        {'build': 19044, 'ubr': 6332, 'kb': 'KB5065429'}, {'build': 19045, 'ubr': 6332, 'kb': 'KB5065429'}]}}},
        'VERIFIED: KB5066913 (the audit of SMB clients without signing came to the supported releases of Windows 10 with the updates of September 9, 2025) and LanmanServer.admx of Windows 10 22H2',
        'https://support.microsoft.com/help/5066913'),
    '10760': ({'families': _ENT_EDU}, 'VERIFIED: Policy CSP Experience AllowWindowsConsumerFeatures (Enterprise and Education only)',
        R_CSP + 'experience'),
    '10674': ({'families': _ENT_EDU}, 'VERIFIED: Configure Credential Guard (Enterprise and Education only)',
        'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure'),
}
_XBOX = {'11050': ('XboxGipSvc', 'Xbox Accessory Management'), '11052': ('XblAuthManager', 'Xbox Live Auth Manager'),
         '11054': ('XblGameSave', 'Xbox Live Game Save'), '11056': ('XboxNetApiSvc', 'Xbox Live Networking')}
# The baseline sets each Xbox service twice, as its Start value (the ids above) and as the service (the next id):
# both are N/A on a PC without it. The Xbox services are not a risk in themselves, so their absence is not a pass.
for _hid in list(_XBOX):
    _XBOX[str(int(_hid) + 1)] = _XBOX[_hid]
# A service that the baseline switches off and that a PC may not have: one that is not installed has nothing to
# switch off, and setting its start type would only create an empty service key.
for _hid, (_svc, _name) in _XBOX.items():
    MSB_CONDITIONS[_hid] = ({'service': _svc, 'requiresText': 'The %s service (%s) is not installed on this PC, so there is nothing to switch off.' % (_name, _svc)},
                            'INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)',
                            R_SVCGUIDE)
# The SMB 1.0 client is a risk in itself: a PC without it passes, as NET-SMB1FEAT passes without the feature.
MSB_CONDITIONS['10621'] = ({'service': 'MrxSmb10', 'serviceAbsent': 'Pass', 'requiresText': 'The SMB 1.0 client (the MrxSmb10 driver) is not installed on this PC, so there is nothing to switch off.'},
                           'VERIFIED: SMBv1 is not installed by default from Windows 10 1709 on (the page says which editions keep the client and for how long); INFERENCE: the driver is registered only while the SMB 1.0/CIFS client feature is installed',
                           R_SMB1DEF)
# Settings of the membership in a domain (1.35.0, R-453): a PC outside one failed eight checks that could change nothing
# there. The names and explanations say so: "Domain member: ...", NC_ShowSharedAccessUI (sharing on the DNS domain network),
# fBlockNonDomain, EnumerateLocalUsers (domain-joined computers), AllowDomainPINLogon (a domain user).
# Not here: the hash algorithms of the KDC (10730 to 10734). They look like settings of a domain controller, but Windows 11
# has a KDC of its own (LocalKdc), and localkdcsvc.dll of 26H2 names that policy key and all five values.
for _hid in ('10202', '10203', '10204', '10205', '10207', '10652', '10655', '10686', '10687'):
    MSB_CONDITIONS[_hid] = ({'domainJoined': True}, 'VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)', R_LSPCSP)
# The prompt of Administrator protection does nothing where Windows does not have that feature yet.
_AP = next(c for c in CHECKS if c['id'] == 'PRIV-ADMINPROT')
MSB_CONDITIONS['10232'] = (dict(_AP['applies']), 'VERIFIED: Administrator protection (Microsoft Learn): the updates that brought it, as in PRIV-ADMINPROT', _AP['refs'][0])
MSB_CONDITIONS_USED = set()
MSB_FIRST = {}
for _path, _items, _build, _basis, _ref in MSB_FIRST_BUILD:
    for _item in _items:
        MSB_FIRST[(_path.upper(), _item.upper())] = (_build, _basis, _ref)
MSB_FIRST_USED = set()


def build_msb():
    curated = {}
    for c in CHECKS:
        for t in c.get('targets', []) or []:
            k = target_key(t)
            # The policy half of a setting (local) is judged only while it is set, and the baseline asks that it is
            # set, so its item stays a check of its own (RA-ASSIST and MSB-10692, NET-NBTNS and MSB-10657).
            if k and not t.get('local'): curated.setdefault(k, c)
    made = {}
    for it in MSB['items']:
        hid, method, name = ('U' if it['Scope'] == 'user' else '') + it['ID'], it['Method'], it['Name']
        rec_raw, def_raw, op = it['RecommendedValue'], it['DefaultValue'], it['Operator']
        exact = MSB_EXACT.get(hid)
        if exact:
            MSB_EXACT_USED.add(hid)
            op = '='
        t = None
        acc = None
        if method == 'Registry':
            if rec_raw == '':
                BASELINE_SKIPPED.append((hid, name, 'no recommended value in the transcription')); continue
            path = it['RegistryPath'].replace('HKLM:\\', 'HKLM\\').replace('HKCU:\\', 'HKCU\\').rstrip('\\')
            rec = msb_num(rec_raw)
            typ = 'DWord' if rec is not None else 'String'
            if rec is None: rec = rec_raw
            # The transcription has no value types. Every item with a number was looked up in Microsoft's package
            # (registry.pol and GptTmpl.inf): these are text there, and Windows reads them as text.
            if MSB_TEXT_RE.match(path + '\\' + it['RegistryItem']):
                typ, rec = 'String', str(rec)
            eff = msb_num(def_raw) if def_raw != '' else None
            if eff is None and def_raw not in ('', 'None', 'Not configured'): eff = def_raw
            if hid in MSB_EFF:
                MSB_EFF_USED.add(hid)
                eff = MSB_EFF[hid]
                def_raw = '' if eff is None else str(eff)
            cmp, ok = {'=': ('eq', None), '>=': ('ge', None), '<=': ('le', None), '=|0': ('in', [rec, 0])}.get(op, ('eq', None))
            acc = MSB_ACCEPT.get((path.upper(), it['RegistryItem'].upper()))
            if acc:
                MSB_ACCEPT_USED.add((path.upper(), it['RegistryItem'].upper()))
                cmp, ok = acc['cmp'], acc.get('ok')
                if 'eff' in acc: eff = acc['eff']
                if 'rec' in acc: rec = acc['rec']
                if 'eff' in acc or 'rec' in acc: def_raw = '' if eff is None else str(eff)
                if typ == 'String' and ok: ok = [str(x) for x in ok]
            # The transcribed Windows defaults are unverified (one was found wrong), so a generated check
            # passes only when the value is set, as Microsoft's Policy Analyzer compares baselines.
            if hid in MSB_ABSENT_OK:
                t = reg(path, it['RegistryItem'], rec, type=typ, eff=eff, cmp=cmp, ok=ok)
            else:
                t = reg(path, it['RegistryItem'], rec, type=typ, eff=eff, cmp=cmp, ok=ok,
                        absentStatus='Fail', requireSet=True, recRules=(acc or {}).get('recRules'))
        elif method == 'auditpol':
            bits = AUDIT_BITS.get(rec_raw)
            if bits is None:
                BASELINE_SKIPPED.append((hid, name, 'unrecognised audit value')); continue
            t = aud(it['MethodArgument'].upper(), name, bits)
        elif method in ('accountpolicy', 'secedit'):
            key = MSB_SECPOL.get(name) or (it['MethodArgument'].split('\\')[-1] if it['MethodArgument'] else '')
            if not key:
                BASELINE_SKIPPED.append((hid, name, 'no security policy key')); continue
            rec = msb_num(rec_raw)
            cmp = {'>=': 'ge', '<=': 'le'}.get(op, 'eq')
            t = sp(key, rec, cmp=cmp)
        elif method == 'MpPreferenceAsr':
            t = asr(it['MethodArgument'].lower(), msb_num(rec_raw), [msb_num(rec_raw)])
        elif method == 'service':
            t = svc(it['MethodArgument'], 'Disabled', 'Stopped', okStart=['Disabled'], defStart=(def_raw or None))
        elif method == 'accesschk':
            # User rights: assessed read-only (a wrong grant of e.g. SeInteractiveLogonRight locks everyone out).
            names = [x.strip() for x in rec_raw.split(';') if x.strip()]
            dnames = [x.strip() for x in def_raw.split(';') if x.strip()]
            BASELINE_EVAL.append('MSB-' + hid)
            chk('MSB-' + hid, 'MSB', 'User right: ' + name, it['Severity'] if it['Severity'] in ('Low', 'Medium', 'High') else 'Medium', [],
                'Part of the %s: Microsoft limits "%s" (%s) to %s.' % (MSB['baseline'], name, it['MethodArgument'], ', '.join(names) or 'no one'),
                ', '.join(names) or 'No one', ', '.join(dnames) or 'No one', 'None',
                'Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.',
                N, eval_='Test-PlUserRightBaseline', applies={'notFamilies': ['Home']}, admin=True,
                basis='INFERENCE: %s as transcribed in the HardeningKitty finding list (secondary source)' % MSB['baseline'],
                refs=[R_MSB, R_MSBLIST], data=dict({'priv': it['MethodArgument'], 'expected': names, 'default': dnames},
                                                    **({'since': {MSB_SPOOLER_HOLDER: 26200}} if MSB_SPOOLER_HOLDER in names else {})))
            continue
        else:
            BASELINE_SKIPPED.append((hid, name, 'method %s not supported by Palisade' % method)); continue
        rr = MSB_REC_RULES.get(hid)
        if rr:
            MSB_REC_RULES_USED.add(hid)
            t['cmp'] = 'in'
            t['ok'] = [t['rec']]
            t['recRules'] = rr[0]
        k = target_key(t)
        if k in curated:
            BASELINE_KEYS.setdefault(k, []).append(hid)
            # A curated check that covers a setting of the first-build table has to carry the condition itself.
            fk = (t['path'].upper(), t['name'].upper()) if t['kind'] == 'Registry' else None
            if fk in MSB_FIRST:
                MSB_FIRST_USED.add(fk)
                have = (curated[k].get('applies') or {}).get('minBuild', 0)
                if have < MSB_FIRST[fk][0]:
                    sys.exit('%s covers %s\\%s, which exists from build %d on, and has no such condition' % (curated[k]['id'], t['path'], t['name'], MSB_FIRST[fk][0]))
            continue
        if k in made:
            BASELINE_KEYS[k].append(hid)
            continue
        made[k] = hid
        BASELINE_KEYS[k] = [hid]
        applies = {'notFamilies': ['Home']}
        first = MSB_FIRST.get((t['path'].upper(), t['name'].upper())) if t['kind'] == 'Registry' else None
        if first:
            MSB_FIRST_USED.add((t['path'].upper(), t['name'].upper()))
        elif t['kind'] == 'Registry' and t['path'].upper().endswith('\\WINDOWS DEFENDER EXPLOIT GUARD\\ASR\\RULES'):
            # A rule of the baseline: the first build of the curated check of the same rule (ASR_FIRST_BUILD).
            g = t['name'].lower()
            if g not in ASR_GUIDS:
                sys.exit('baseline ASR rule %s has no curated check, so its first build is not known' % g)
            first = (ASR_FIRST_BUILD.get(g, 16299), 'the first Windows 10 version of the rule in the ASR rules reference, as for ASR-' + ASR_GUIDS[g], R_ASR)
        if first:
            applies['minBuild'] = first[0]
        cond = MSB_CONDITIONS.get(hid)
        if cond:
            MSB_CONDITIONS_USED.add(hid)
            applies.update(cond[0])
            if 'families' in applies: del applies['notFamilies']
        loc = (it['RegistryPath'] or '') + ' ' + name
        # Two kinds of "Windows Defender" are not Defender Antivirus, and another antivirus hid them until 1.35.0 (R-454):
        # Enhanced Phishing Protection belongs to SmartScreen (key WTDS), and EDR in block mode is made for PCs where
        # another antivirus is primary (Microsoft Learn, "Endpoint detection and response in block mode").
        other = '\\WTDS\\' in loc.upper() or it['RegistryItem'] == 'PassiveRemediation'
        if ('Windows Defender' in loc and not other) or method == 'MpPreferenceAsr': applies['defender'] = True
        if 'WindowsFirewall' in loc: applies['windowsFirewall'] = True
        sev = it['Severity'] if it['Severity'] in ('Low', 'Medium', 'High') else 'Medium'
        title = name if len(name) <= 140 else name[:137] + '...'
        rv = rec_raw if rec_raw else '(see detail)'
        relation = {'>=': ' or higher', '<=': ' or lower'}.get(op, '')
        what = it['RegistryItem'] or it['MethodArgument'] or name
        risk = 'Part of the %s: Microsoft recommends %s = %s%s (%s).' % (MSB['baseline'], what, rv, relation, it['Category'])
        basis = 'INFERENCE: %s as transcribed in the HardeningKitty finding list (secondary source)' % MSB['baseline']
        refs = [R_MSB, R_MSBLIST]
        if method == 'Registry':
            basis += '; registry type as in the policy files of the baseline package'
            if t['type'] == 'String': refs.append(R_SCT)
        shown_def = def_raw
        if acc:
            relation = {'eq': '', 'ge': ' or higher', 'le': ' or lower', 'in': ' (also accepted: %s)' % ', '.join(str(x) for x in (acc.get('ok') or []) if x != t['rec'])}[acc['cmp']]
            if 'rec' in acc:
                # A later baseline changed the value: Palisade recommends the new one and still accepts the old.
                rv = str(acc['rec'])
                risk += ' Palisade recommends %s instead: %s' % (rv, acc['why'])
                basis += '; recommended value from a later Microsoft baseline'
            else:
                risk += ' Palisade also accepts stricter values: ' + acc['why']
                basis += '; stricter values accepted per Microsoft documentation'
            refs.append(acc['ref'])
            if 'eff' in acc: shown_def = str(acc['eff'])
        if hid in MSB_ABSENT_OK:
            relation = ' or not set'
            risk += ' Microsoft\'s own policy file removes the value, so a PC without it passes.'
        if exact:
            risk += ' ' + exact[0]
            basis += '; comparison corrected per Microsoft documentation'
            refs.append(exact[1])
        if first:
            basis += '; first Windows build ' + first[1]
            refs.append(first[2])
        if rr:
            risk += ' On Windows 10: ' + rr[0][0]['why']
            basis += '; ' + rr[1]
            if rr[2] not in refs: refs.append(rr[2])
        if cond:
            basis += '; ' + cond[1]
            if cond[2] not in refs: refs.append(cond[2])
        chk('MSB-' + hid, 'MSB', title, sev, [], risk,
            '%s = %s%s' % (what, rv, relation),
            'Not configured' + ((' (effective ' + shown_def + ')') if shown_def else ''),
            'Medium', 'Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.',
            ['Baseline'], targets=[t], applies=applies, reboot=hid in MSB_REBOOT, admin=(method in ('auditpol', 'accountpolicy', 'secedit')),
            basis=basis, refs=refs)
    for c in CHECKS:
        if c['cat'] == 'MSB': continue
        if any(target_key(t) in BASELINE_KEYS for t in (c.get('targets') or []) if target_key(t) and not t.get('local')):
            if 'Baseline' not in c['profiles']: c['profiles'] = c['profiles'] + ['Baseline']


build_msb()
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import effects_src  # noqa: E402  (side effects: needs the finished CHECKS list)
EFFECT_ERRORS = effects_src.apply(CHECKS, MSB['items'])
import routes_src  # noqa: E402  (where a read-only check is changed: needs the finished CHECKS list)
ROUTE_ERRORS = routes_src.apply(CHECKS)
if MSB_FIRST_USED != set(MSB_FIRST):
    sys.exit('MSB_FIRST_BUILD names settings that are not in the baseline: %r' % sorted(set(MSB_FIRST) - MSB_FIRST_USED))
if MSB_CONDITIONS_USED != set(MSB_CONDITIONS):
    sys.exit('MSB_CONDITIONS names baseline items that are not generated checks: %r' % sorted(set(MSB_CONDITIONS) - MSB_CONDITIONS_USED))
if MSB_REC_RULES_USED != set(MSB_REC_RULES):
    sys.exit('MSB_REC_RULES names baseline items that are not generated checks: %r' % sorted(set(MSB_REC_RULES) - MSB_REC_RULES_USED))
if MSB_EXACT_USED != set(MSB_EXACT):
    sys.exit('MSB_EXACT names baseline items that are not generated checks: %r' % sorted(set(MSB_EXACT) - MSB_EXACT_USED))
if MSB_EFF_USED != set(MSB_EFF):
    sys.exit('MSB_EFF names baseline items that are not generated checks: %r' % sorted(set(MSB_EFF) - MSB_EFF_USED))
if MSB_ACCEPT_USED != set(MSB_ACCEPT):
    sys.exit('MSB_ACCEPT names settings that are not in the baseline: %r' % sorted(set(MSB_ACCEPT) - MSB_ACCEPT_USED))

# ---------------------------------------------------------------- validation
ATTACK_RE = re.compile(r'^T\d{4}(\.\d{3})?$')
SEVS = {'Critical', 'High', 'Medium', 'Low', 'Info'}
IMPACTS = {'None', 'Low', 'Medium', 'High'}
KINDS = {'Registry', 'Service', 'MpPref', 'MpAsr', 'FwProfile', 'Smb', 'NetProto', 'Feature', 'Audit', 'SecPol', 'EventLog', 'LocalUser', 'Appx'}
HIVES = ('HKLM\\', 'HKCU\\')
CMPS = {'eq', 'in', 'ge', 'le', 'range', 'absent', 'bits', 'empty', 'eqns', 'fn'}

ATTACK_DB = json.loads((pathlib.Path(__file__).resolve().parent / 'attack_enterprise.json').read_text(encoding='ascii'))
ATTACK_ACTIVE = ATTACK_DB['techniques']


FAMILIES = {'Home', 'Pro', 'Enterprise', 'Education', 'LTSC', 'Server', 'Other'}
APPLIES_KEYS = {'minBuild', 'maxBuild', 'minUbr', 'minUpdate', 'families', 'notFamilies', 'domainJoined', 'managed',
                'joined', 'defender', 'windowsFirewall', 'requiresFn', 'requiresAbsent', 'service', 'serviceAbsent', 'requiresText', 'why', 'win10'}
# What stands for the conditions on the release on Windows 10 (1.36.0); policy: a value the ADMX file of the PC has to name.
WIN10_KEYS = {'minBuild', 'maxBuild', 'minUpdate', 'policy', 'why'}
RULE_KEYS = {'minBuild', 'maxBuild', 'minUpdate', 'families', 'notFamilies'}


def check_min_update(where, mu):
    """A minUpdate condition: the date of the update and, per release, the first revision that has it."""
    errs = []
    if not isinstance(mu, dict) or set(mu) != {'date', 'builds'}:
        return [where + ': minUpdate needs exactly date and builds']
    if not re.match(r'^\d{4}-\d{2}-\d{2}$', mu['date']): errs.append(where + ': minUpdate date not yyyy-mm-dd')
    seen = set()
    for e in mu['builds']:
        # date: the day this release got the change, where it is another one than that of the rest (1.35.0)
        if set(e) - {'build', 'ubr', 'kb', 'date'} or not isinstance(e.get('build'), int) or not isinstance(e.get('ubr'), int):
            errs.append(where + ': minUpdate entry needs int build and ubr (and kb, date)')
            continue
        if 'date' in e and not re.match(r'^\d{4}-\d{2}-\d{2}$', e['date']): errs.append(where + ': minUpdate entry date not yyyy-mm-dd')
        if e['build'] in seen: errs.append(where + ': minUpdate names build %d twice' % e['build'])
        seen.add(e['build'])
        if 'kb' in e and not re.match(r'^KB\d{6,7}$', e['kb']): errs.append(where + ': bad KB ' + e['kb'])
    if not seen: errs.append(where + ': minUpdate without builds')
    return errs


def check_conditions(where, cond, extra):
    """Applies conditions of a check (extra = the keys allowed besides) or the conditions of one rule."""
    errs = []
    for k in set(cond) - extra:
        errs.append('%s: unknown condition %s' % (where, k))
    for k in ('minBuild', 'maxBuild'):
        if k in cond and not isinstance(cond[k], int): errs.append('%s: %s not int' % (where, k))
    if 'minBuild' in cond and 'maxBuild' in cond and cond['minBuild'] > cond['maxBuild']: errs.append(where + ': minBuild above maxBuild')
    for k in ('families', 'notFamilies'):
        for f in cond.get(k, []):
            if f not in FAMILIES: errs.append('%s: unknown edition family %s' % (where, f))
    if 'families' in cond and 'notFamilies' in cond: errs.append(where + ': families and notFamilies together')
    if 'minUpdate' in cond: errs += check_min_update(where, cond['minUpdate'])
    if 'why' in cond and not (isinstance(cond['why'], str) and cond['why'].endswith('.')): errs.append(where + ': why must be a sentence')
    w10 = cond.get('win10')
    if w10 is not None:
        if not w10: errs.append(where + ': empty win10')
        errs += check_conditions(where + ' win10', w10, WIN10_KEYS)
        for b in [w10[k] for k in ('minBuild', 'maxBuild') if k in w10] + [e.get('build') for e in (w10.get('minUpdate') or {}).get('builds', [])]:
            if not isinstance(b, int) or b >= 22000: errs.append('%s win10: build %s is not of Windows 10' % (where, b))
        pol = w10.get('policy')
        if pol is not None and (set(pol) != {'file', 'name'} or not re.match(r'^[A-Za-z0-9-]+\.admx$', pol['file']) or not re.match(r'^\w+$', pol['name'])):
            errs.append(where + ' win10: policy needs an ADMX file and a value name')
    # What is missing when a program or service a check needs is not there: a sentence that names it.
    if 'requiresFn' in cond and 'requiresText' not in cond: errs.append(where + ': requiresFn without requiresText (name what is missing)')
    if 'requiresText' in cond:
        if 'requiresFn' not in cond and 'service' not in cond: errs.append(where + ': requiresText without requiresFn or service')
        if not (isinstance(cond['requiresText'], str) and cond['requiresText'].endswith('.') and 'not' in cond['requiresText']):
            errs.append(where + ': requiresText must be a sentence that says what is not there')
    if 'service' in cond and not re.match(r'^[A-Za-z0-9_.-]+$', str(cond['service'])): errs.append(where + ': bad service name')
    # A service that is not installed: Pass when the check switches off something risky (nothing on the PC is in
    # the state it warns of), N/A otherwise. Either way the check is not hardened, and nothing is written.
    if 'serviceAbsent' in cond:
        if 'service' not in cond: errs.append(where + ': serviceAbsent without service')
        if cond['serviceAbsent'] not in ('Pass', 'N/A'): errs.append(where + ': serviceAbsent must be Pass or N/A')
    if 'requiresAbsent' in cond:
        if 'requiresFn' not in cond: errs.append(where + ': requiresAbsent without requiresFn')
        if cond['requiresAbsent'] not in ('Pass', 'N/A'): errs.append(where + ': requiresAbsent must be Pass or N/A')
    return errs


SRC_TEXT = '\n'.join(p.read_text(encoding='utf-8') for p in sorted((pathlib.Path(__file__).resolve().parent.parent / 'src').glob('*.ps1')))


def validate():
    errs = []
    ids = set()
    cats = {c['id'] for c in CATEGORIES}
    for c in CHECKS:
        cid = c['id']
        if cid in ids: errs.append('duplicate id ' + cid)
        ids.add(cid)
        if c['cat'] not in cats: errs.append(cid + ': bad category')
        if c['sev'] not in SEVS: errs.append(cid + ': bad severity')
        if c['impact'] not in IMPACTS: errs.append(cid + ': bad impact')
        for a in c['attack']:
            if not ATTACK_RE.match(a): errs.append(cid + ': bad ATT&CK id ' + a)
            elif a not in ATTACK_ACTIVE:
                errs.append(cid + ': ATT&CK id %s is revoked, deprecated or unknown in Enterprise ATT&CK v%s' % (a, ATTACK_DB['version']))
        if len(set(c['attack'])) != len(c['attack']): errs.append(cid + ': duplicate ATT&CK id')
        for p in c['profiles']:
            if p not in ('Essential', 'Strict', 'Baseline'): errs.append(cid + ': bad profile ' + p)
        if not c['basis'].startswith(('VERIFIED:', 'INFERENCE:')): errs.append(cid + ': basis tag')
        for r in c['refs']:
            if not r.startswith('https://'): errs.append(cid + ': ref not https ' + r)
        has_t = 'targets' in c
        has_e = 'eval' in c
        has_f = 'targetsFn' in c
        if (has_t + has_e + has_f) != 1: errs.append(cid + ': needs exactly one of targets/eval/targetsFn')
        if 'applies' in c: errs += check_conditions(cid, c['applies'], APPLIES_KEYS)
        if c['profiles'] and not (has_t or has_f): errs.append(cid + ': profile member without targets')
        for t in c.get('targets', []):
            k = t['kind']
            if k not in KINDS: errs.append(cid + ': bad kind ' + k)
            if 'cmp' in t and t['cmp'] not in CMPS: errs.append(cid + ': bad cmp ' + t['cmp'])
            if k == 'Registry':
                if not t['path'].startswith(HIVES): errs.append(cid + ': bad hive ' + t['path'])
                if t['type'] not in ('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary'): errs.append(cid + ': bad reg type')
                if t['cmp'] in ('in',) and 'ok' not in t: errs.append(cid + ': in without ok')
                if t['cmp'] == 'range' and len(t.get('ok', [])) != 2: errs.append(cid + ': range needs [min,max]')
                if t['rec'] is not None and t['type'] == 'DWord' and not isinstance(t['rec'], int): errs.append(cid + ': DWord rec not int')
                # The two halves of a setting name each other and are judged alike.
                for mine, other in (('policy', 'local'), ('local', 'policy')):
                    if mine not in t: continue
                    twin = [x for x in c['targets'] if x['kind'] == 'Registry' and x.get(other) == {'path': t['path'], 'name': t['name']}
                            and t[mine] == {'path': x['path'], 'name': x['name']}]
                    if len(twin) != 1 or any(twin[0].get(k) != t.get(k) for k in ('type', 'rec', 'cmp', 'ok', 'off', 'recRules')):
                        errs.append('%s: %s\\%s names a %s value that is no target of the same kind beside it' % (cid, t['path'], t['name'], mine))
                if 'unset' in t:
                    if set(t['unset']) - {'setup'} != {'path', 'name'} or t['unset'].get('setup', True) is not True or not t['unset']['path'].startswith(HIVES): errs.append(cid + ': unset needs path and name of a registry value')
                    if t.get('unsetFn') or t.get('local') or t.get('policy') or t.get('requireSet'): errs.append(cid + ': unset together with another way to read the value while it is not set')
                if t.get('unsetFn') and ('function %s {' % t['unsetFn']) not in SRC_TEXT: errs.append('%s: unsetFn %s is no function' % (cid, t['unsetFn']))
            if k == 'MpAsr' and not re.match(r'^[0-9a-f-]{36}$', t['id']): errs.append(cid + ': bad ASR guid')
            for rk, field in (('effRules', 'eff'), ('defRules', 'def'), ('recRules', 'rec')):
                for r in t.get(rk, []):
                    errs += check_conditions('%s %s' % (cid, rk), r, RULE_KEYS | ({field, 'ok', 'why'} if rk == 'recRules' else {field}))
                    if field not in r: errs.append('%s %s: rule without %s' % (cid, rk, field))
                    if rk == 'recRules' and t.get('cmp') == 'in' and 'ok' not in r: errs.append(cid + ' recRules: in without ok')
            if k == 'Audit' and not re.match(r'^\{[0-9A-F]{8}-69AE-11D9-BED3-505054503030\}$', t['guid']): errs.append(cid + ': bad audit guid')
        if c.get('toggle') and not c['profiles']: pass
    errs += EFFECT_ERRORS
    errs += ROUTE_ERRORS
    toggles = [c['toggle'] for c in CHECKS if c.get('toggle')]
    if len(toggles) != len(set(toggles)): errs.append('duplicate toggle labels')
    return errs

EXTRA_REFS = {
    'LOG-SBL': [R_PSLOG], 'LOG-PSMODULE': [R_PSLOG],
    'AV-EXCL': [R_EXCL], 'AV-AMSIPROV': [R_AMSI], 'AV-AMSIWSH': [R_AMSI],
    'PRIV-AIE': [R_AIE, R_AA23], 'PLAT-MITIGATIONS': [R_EXPLOIT], 'PLAT-SEHOP': [R_EXPLOIT],
    'LOG-SYSMON': [R_SYSMON], 'FW-ENABLED': [R_FW], 'FW-INBOUND': [R_FW], 'FW-LOGDROP': [R_FW], 'FW-RULES': [R_FW],
    'SVC-FIREWALL': [R_FW], 'DATA-BITLOCKER': [R_BITLOCKER], 'NET-REMOTESAM': [R_REMOTESAM],
    'EXEC-SMARTSCREEN': [R_SMARTSCREEN], 'EXEC-SMARTSCREENBLOCK': [R_SMARTSCREEN], 'EXEC-EDGESS': [R_SMARTSCREEN],
    'PLAT-SECUREBOOT': [R_SECUREBOOT], 'CRED-CREDSSP': [R_CREDSSP],
    # CISA/NSA AA23-278A top ten misconfigurations: patching, share ACLs, credential hygiene,
    # privilege separation, unrestricted code execution
    'UPD-PENDING': [R_AA23], 'NET-SHARES': [R_AA23], 'CRED-WDIGEST': [R_AA23], 'CRED-LMHASH': [R_AA23],
    'CRED-AUTOLOGON': [R_AA23], 'CRED-BLANKPW': [R_AA23], 'PRIV-UACUSER': [R_AA23], 'ACCT-ADMINS': [R_AA23],
    'EXEC-WSH': [R_AA23], 'EXEC-SCRIPTASSOC': [R_AA23],
}


def attack_url(tid):
    base, _, sub = tid.partition('.')
    return 'https://attack.mitre.org/techniques/%s/%s' % (base, (sub + '/') if sub else '')


def enrich_refs():
    """Every check cites at least its ATT&CK technique pages; selected checks get vendor docs."""
    known = {c['id'] for c in CHECKS}
    for k in EXTRA_REFS:
        if k not in known:
            sys.exit('EXTRA_REFS names unknown check ' + k)
    for c in CHECKS:
        refs = list(c['refs'])
        for r in EXTRA_REFS.get(c['id'], []) + [attack_url(a) for a in c['attack']]:
            if r not in refs:
                refs.append(r)
        c['refs'] = refs


if __name__ == '__main__':
    enrich_refs()
    errs = validate()
    if errs:
        print('\n'.join(errs)); sys.exit(1)
    used = sorted({a for c in CHECKS for a in c['attack']})
    out = {'schema': 1, 'generated': 'Palisade catalog', 'attackVersion': ATTACK_DB['version'],
           'attackNames': {a: ATTACK_ACTIVE[a] for a in used},
           'baseline': {'name': MSB['baseline'], 'source': R_MSB, 'transcription': R_MSBLIST, 'items': len(MSB['items']),
                        'keys': sorted(BASELINE_KEYS), 'evalChecks': BASELINE_EVAL, 'notImplemented': [{'id': a, 'name': b, 'why': c} for a, b, c in BASELINE_SKIPPED]},
           'categories': CATEGORIES, 'checks': CHECKS}
    path = pathlib.Path(__file__).resolve().parent.parent / 'gen' / 'catalog.json'
    path.write_bytes((json.dumps(out, indent=1, ensure_ascii=True) + '\n').encode('ascii'))
    print('checks: %d  (targets: %d)  toggles: %d  essential: %d  strict-only: %d' % (
        len(CHECKS), sum(len(c.get('targets', [])) for c in CHECKS),
        sum(1 for c in CHECKS if c.get('toggle')),
        sum(1 for c in CHECKS if 'Essential' in c['profiles']),
        sum(1 for c in CHECKS if c['profiles'] == ['Strict'])))
    print('baseline: %d settings, %d implemented as targets (%d generated MSB checks), %d not implemented' % (
        len(MSB['items']), sum(len(v) for v in BASELINE_KEYS.values()) + len(BASELINE_EVAL), sum(1 for c in CHECKS if c['cat'] == 'MSB'), len(BASELINE_SKIPPED)))
    print('wrote', path, path.stat().st_size, 'bytes')
