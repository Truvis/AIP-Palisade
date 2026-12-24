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
        policy=None, local=None, unsetFn=None, unset=None):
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

def feat(name, rec='Disabled', ok=None, absentOk=True):
    return {'kind': 'Feature', 'name': name, 'rec': rec, 'def': None,
            'ok': ok or ['Disabled', 'DisabledWithPayloadRemoved'], 'absentOk': absentOk}

def aud(guid, sub, rec):
    return {'kind': 'Audit', 'guid': guid, 'sub': sub, 'rec': rec, 'def': None, 'cmp': 'bits'}

def sp(key, rec, cmp='eq', ok=None, def_=None):
    t = {'kind': 'SecPol', 'key': key, 'rec': rec, 'def': def_, 'cmp': cmp}
    if ok is not None: t['ok'] = ok
    return t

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
chk('UPD-SUPPORT', 'UPD', 'Windows version still receives security updates', 'Critical',
    ['T1190', 'T1203', 'T1068'],
    'An out-of-support build stops receiving security fixes, so every new Windows CVE stays exploitable indefinitely. Poor patch management is one of the ten misconfigurations NSA/CISA red teams find most often.',
    'Run a Windows 11 release inside its servicing window (Home/Pro 24 months, Enterprise/Education 36 months), or, where Microsoft sells them (Windows 10 22H2, LTSB 2016, LTSC 2021), take part in Extended Security Updates.',
    'Depends on install date; Windows does not upgrade feature releases on managed devices automatically.',
    'None', 'Upgrading the feature release is an OS update, not a setting; plan it through your normal update channel.',
    N, eval_='Test-PlOsSupport', basis='VERIFIED: KB5121794 and Microsoft message-center dates (24H2 Home/Pro ended 2026-10-13; Ent/Edu 2027-10)',
    refs=[R_26H2, R_AA23])
chk('UPD-RECENT', 'UPD', 'Latest quality update installed recently', 'High', ['T1190', 'T1203'],
    'Monthly cumulative updates close actively exploited vulnerabilities; a device that has not installed one in 45+ days is likely missing fixes for exploited CVEs.',
    'Newest installed cumulative update is less than 45 days old.', 'Windows Update installs monthly updates automatically unless deferred or blocked.',
    'None', 'Read-only. Install pending updates through Windows Update.',
    N, eval_='Test-PlPatchRecency', basis='INFERENCE: install time of the newest cumulative update package in the servicing store (Win32_QuickFixEngineering dates when there is none); 45-day threshold is a policy choice', refs=[R_AA23])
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
    ], basis='VERIFIED: NoAutoUpdate and AUOptions (1: Keep my computer up to date is disabled in Automatic Updates), Manage additional Windows Update settings; the other values of AUOptions are those WindowsUpdate.admx offers; INFERENCE: DisableWindowsUpdateAccess', refs=[R_WUSET, R_AA23])
chk('UPD-PENDING', 'UPD', 'Pending reboot to finish servicing', 'Low', [],
    'Updates staged but awaiting restart are not protecting the system yet.',
    'No pending reboot.', 'n/a', 'None', 'Read-only. Restart to complete servicing.', N,
    eval_='Test-PlPendingReboot', basis='INFERENCE: CBS RebootPending / WU RebootRequired / PendingFileRenameOperations')

# =========================================================== AV
chk('AV-PRIMARY', 'AV', 'An antivirus product is active and up to date', 'Critical', ['T1685'],
    'With no active real-time antivirus, commodity malware and ransomware run unchallenged. If another antivirus is registered, Defender steps aside (disabled, or passive on a PC in Microsoft Defender for Endpoint or with Smart App Control on) and the Defender checks in this tool become informational.',
    'At least one registered AV product reports enabled and up to date.', 'Microsoft Defender Antivirus active.',
    'None', 'Read-only (Windows Security Center, client SKUs only).', N,
    eval_='Test-PlAvProducts', basis='INFERENCE: root\\SecurityCenter2 AntiVirusProduct productState decoding is undocumented but widely used')
chk('AV-DEFACTIVE', 'AV', 'Microsoft Defender Antivirus is the active antivirus (review)', 'Medium', ['T1685'],
    'With another antivirus on, Defender is disabled, or passive on a PC in Microsoft Defender for Endpoint, and its attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection do not run. What protects the PC then depends on the other product, which may have no behavior-based blocking (EDR).',
    'Defender active (running mode Normal), or the other antivirus reviewed and known to cover what Defender would do', 'Active, unless another antivirus is installed',
    'None', 'Read-only. Palisade does not install or remove antivirus products.', N,
    eval_='Test-PlDefenderActive',
    basis='VERIFIED: Microsoft Defender Antivirus compatibility with other security products (with a non-Microsoft antivirus, Defender goes into disabled mode on a Windows client not onboarded to Defender for Endpoint, or passive mode with Smart App Control on; network protection, attack surface reduction rules, controlled folder access, cloud-delivered protection and PUA protection run in active mode only); Microsoft Defender Antivirus in passive mode (AMRunningMode Normal, Passive, EDR Block Mode); INFERENCE: Security Center productState decoding, as AV-PRIMARY', refs=[R_DEFCOMPAT, R_DEFPASSIVE])
chk('AV-RTP', 'AV', 'Defender real-time protection on', 'Critical', ['T1685'],
    'Real-time protection is the on-access scanner. Disabling it is the first thing hands-on-keyboard operators do before staging tools.',
    'DisableRealtimeMonitoring = False', 'On', 'Low', 'With Tamper Protection on, Windows ignores attempts to turn this off, which is intended.',
    E, targets=[mp('DisableRealtimeMonitoring', False, def_=False)], toggle='Defender real-time protection on',
    applies=DEFENDER, runtimeFn='Get-PlRtpRuntime', basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
chk('AV-BEHAV', 'AV', 'Defender behavior monitoring on', 'High', ['T1685', 'T1059'],
    'Behavior monitoring catches fileless and living-off-the-land activity that has no file on disk to scan.',
    'DisableBehaviorMonitoring = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableBehaviorMonitoring', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
chk('AV-IOAV', 'AV', 'Defender scans downloads and attachments', 'High', ['T1566.001', 'T1105'],
    'IOAV scanning inspects files as browsers and mail clients write them, before the user opens the payload.',
    'DisableIOAVProtection = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableIOAVProtection', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
chk('AV-SCRIPT', 'AV', 'Defender script scanning on', 'High', ['T1059.001', 'T1059.005', 'T1059.007'],
    'Script scanning (with AMSI) inspects PowerShell, VBScript and JScript content at execution time, including deobfuscated buffers.',
    'DisableScriptScanning = False', 'On', 'Low', 'No expected breakage.', E,
    targets=[mp('DisableScriptScanning', False, def_=False)], applies=DEFENDER,
    basis='INFERENCE: Set-MpPreference page wording for this parameter is inverted; standard semantics assumed', refs=[R_MPPREF])
chk('AV-ARCHIVE', 'AV', 'Defender scans archive files', 'Low', ['T1027'],
    'Malware is commonly delivered inside ZIP/RAR/ISO containers; skipping archives leaves the payload unscanned until extraction.',
    'DisableArchiveScanning = False', 'On', 'Low', 'Slightly longer scans.', E,
    targets=[mp('DisableArchiveScanning', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference', refs=[R_MPPREF])
chk('AV-MAPS', 'AV', 'Cloud-delivered protection (MAPS) on', 'High', ['T1204.002'],
    'Cloud protection supplies verdicts for never-before-seen files within seconds; without it Defender relies on local signatures only, and several ASR rules (prevalence, obfuscated scripts, ransomware) stop working.',
    'MAPSReporting = Advanced (2)', 'Advanced', 'Low', 'Sends file metadata to Microsoft.', E,
    targets=[mp('MAPSReporting', 2, ok=[1, 2], def_=2)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (0 Disabled, 1 Basic, 2 Advanced)', refs=[R_MPPREF, R_CLOUD])
chk('AV-SAMPLES', 'AV', 'Automatic sample submission on', 'Medium', ['T1204.002'],
    'Block-at-first-sight needs automatic sample submission. With samples set to never send, unknown files are not detonated in the cloud.',
    'SubmitSamplesConsent = Send safe samples (1) or Send all (3)', 'Send safe samples', 'Low',
    'Sends suspicious files (without personal data, for safe samples) to Microsoft.', E,
    targets=[mp('SubmitSamplesConsent', 1, ok=[1, 3], def_=1)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP / Set-MpPreference (0 prompt, 1 safe, 2 never, 3 all)', refs=[R_MPPREF, R_DEFCSP])
chk('AV-BAFS', 'AV', 'Block at first sight on', 'High', ['T1204.002'],
    'Holds new executables for a cloud verdict before first execution, which catches freshly compiled loaders.',
    'DisableBlockAtFirstSeen = False', 'On', 'Low', 'Brief delay on first launch of unknown files.', E,
    targets=[mp('DisableBlockAtFirstSeen', False, def_=False)], applies=DEFENDER,
    basis='VERIFIED: Configure block at first sight', refs=[R_BAFS])
chk('AV-CLOUDLEVEL', 'AV', 'Cloud block level High or stricter', 'Medium', ['T1204.002'],
    'Raises how aggressively the cloud blocks unknown files. High catches more first-stage loaders at a modest false-positive cost.',
    'CloudBlockLevel = High (2), High+ (4) or Zero tolerance (6)', 'Default (0)', 'Medium',
    'More false positives on niche or self-built software. Test on developer workstations first.', S,
    targets=[mp('CloudBlockLevel', 2, ok=[2, 4, 6], def_=0)], applies=DEFENDER_1709,
    basis='VERIFIED: Defender CSP CloudBlockLevel (0 default, 1 moderate, 2 high, 4 high+, 6 zero tolerance)', refs=[R_DEFCSP, R_CLOUD])
chk('AV-CLOUDTIMEOUT', 'AV', 'Extended cloud check timeout', 'Low', ['T1204.002'],
    'Gives the cloud more time (up to an extra 50 s) to analyze a suspicious file before it is allowed to run.',
    'CloudExtendedTimeout >= 20 (recommended 50)', '0', 'Low', 'Unknown files may take longer to open.', S,
    targets=[{'kind': 'MpPref', 'name': 'CloudExtendedTimeout', 'rec': 50, 'def': 0, 'cmp': 'ge', 'ok': [20]}],
    applies=DEFENDER_1709, basis='VERIFIED: Set-MpPreference (standard 10 s, extend by up to 50 s)', refs=[R_MPPREF])
chk('AV-PUA', 'AV', 'Potentially unwanted app (PUA) blocking on', 'Medium', ['T1204.002', 'T1219'],
    'PUA blocking stops bundleware, crypto-miners and dual-use tools (including some remote access tools) that are not classified as malware.',
    'PUAProtection = Enabled (1)', 'Disabled on many builds; Windows Security may enable it', 'Low',
    'Some free-software installers with bundled offers will be blocked.', E,
    targets=[mp('PUAProtection', 1, ok=[1], def_=0)], toggle='Block potentially unwanted apps', applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)', refs=[R_MPPREF])
chk('AV-NETPROT', 'AV', 'Network protection in block mode', 'High', ['T1189', 'T1071.001', 'T1566.002'],
    'Network protection applies SmartScreen reputation to all outbound connections from every process (not just Edge), blocking phishing, C2 and exploit-kit domains.',
    'EnableNetworkProtection = Enabled (1)', 'Disabled (0)', 'Low',
    'Rarely blocks low-reputation sites. Audit mode (2) only records what it would block, so it does not pass.', E,
    targets=[mp('EnableNetworkProtection', 1, ok=[1], def_=0)], toggle='Network protection (block)', applies=DEFENDER_1709,
    basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)', refs=[R_MPPREF])
chk('AV-CFA', 'AV', 'Controlled folder access (ransomware protection)', 'Medium', ['T1486'],
    'Blocks untrusted processes from modifying files in protected folders (Documents, Pictures, Desktop...), which blunts ransomware encryption of user data.',
    'EnableControlledFolderAccess = Enabled (1)', 'Disabled (0)', 'High',
    'Legitimate apps that save to Documents may be blocked until allowed, PowerShell transcripts written there among them. Start in audit mode (2) on production machines.', S,
    targets=[mp('EnableControlledFolderAccess', 1, ok=[1], def_=0)], toggle='Ransomware: controlled folder access',
    applies=DEFENDER_1709, basis='VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode); Policy CSP Defender (3 blocks writes to disk sectors only and lets untrusted apps change files in protected folders, so it does not pass)', refs=[R_MPPREF, R_DEFCSP])
chk('AV-TAMPER', 'AV', 'Defender Tamper Protection on', 'High', ['T1685'],
    'Tamper Protection prevents local admins and malware from disabling Defender components through PowerShell, the registry or Group Policy.',
    'Tamper Protection on', 'On for consumer and most MDE-onboarded devices', 'None',
    'Tamper Protection cannot be changed by scripts; turn it on in Windows Security > Virus & threat protection settings, or through Intune.', N,
    eval_='Test-PlTamperProtection', applies=DEFENDER, basis='INFERENCE: Get-MpComputerStatus IsTamperProtected', refs=[R_MPPREF])
chk('AV-SIGAGE', 'AV', 'Defender security intelligence is current', 'High', ['T1685'],
    'Stale signatures miss current malware families; signatures older than a week usually mean updates are blocked or broken.',
    'Antivirus signature age <= 3 days', 'Updated several times a day', 'None', 'Read-only. Run Update-MpSignature or Windows Update.', N,
    eval_='Test-PlSignatureAge', applies=DEFENDER, basis='INFERENCE: Get-MpComputerStatus AntivirusSignatureAge')
chk('AV-EXCL', 'AV', 'No broad or suspicious Defender exclusions', 'High', ['T1685', 'T1564.012'],
    'Attackers add exclusions (whole drives, %TEMP%, user profiles, .exe/.ps1 extensions, powershell.exe) so their tooling is never scanned. The exclusions of attack surface reduction rules, the programs allowed through controlled folder access, and the exclusions of brute-force and remote encryption protection open the same kind of hole in those protections. Any exclusion is non-default and deserves review.',
    'No exclusions, or only narrow, documented application paths.', 'None configured', 'None',
    'Read-only here; remove unneeded exclusions in Windows Security or with Remove-MpPreference after review.', N,
    eval_='Test-PlDefenderExclusions', admin=True, applies=DEFENDER,
    basis='INFERENCE: Get-MpPreference Exclusion* plus policy Exclusions keys; non-admins cannot read exclusions. VERIFIED (1.21.0): AttackSurfaceReductionOnlyExclusions and ControlledFolderAccessAllowedApplications (Set-MpPreference); INFERENCE: AttackSurfaceReductionRules_RuleSpecificExclusions, BruteForceProtectionExclusions and RemoteEncryptionProtectionExclusions, named only in the Defender WMI class and CSP',
    refs=[R_MPPREF])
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
    ], basis='INFERENCE: Microsoft Defender Antivirus ADMX value names')
chk('AV-AMSIPROV', 'AV', 'An AMSI provider is registered, with its DLL on disk', 'High', ['T1685'],
    'The Antimalware Scan Interface lets AV inspect script content after deobfuscation. With no provider registered, or none whose DLL is there, PowerShell/VBA/JScript buffers are never inspected. A provider that is not signed is judged in the inventory under PERS-EVASION (1.24.0: one check per place).',
    'One or more providers under HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers with the DLL present', 'Defender (or the active AV) registers a signed provider', 'None',
    'Read-only. A missing provider usually means AV tampering or a broken AV install; reinstall or repair the antivirus.', N,
    eval_='Test-PlAmsiProviders', basis='INFERENCE: AMSI provider registration key and COM InprocServer32 path; the DLL read from disk (1.24.0: its signature is judged under PERS-EVASION)')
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
    ('56a863a9-875e-4185-98a7-b882c64b5ce5', 'VULNDRV', 'Block abuse of exploited vulnerable signed drivers', 'High', ['T1068', 'T1014'], 1, [1], E, 'Low',
     'Standard protection rule. Blocks writing known-vulnerable signed drivers to disk (BYOVD). It does not unload drivers that are already present.'),
    ('9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'LSASS', 'Block credential stealing from LSASS', 'High', ['T1003.001'], 1, [1], E, 'Low',
     'Standard protection rule. Microsoft says it is redundant when LSA protection or Credential Guard is on, but harmless. Expect a high volume of audit events. Warn mode is not supported.'),
    ('e6db77e5-3df2-4cf1-b95a-636979351e5b', 'WMIPERSIST', 'Block persistence through WMI event subscription', 'High', ['T1546.003'], 1, [1], E, 'Low',
     'Standard protection rule. If Configuration Manager is in use, test in audit mode first.'),
    ('d4f940ab-401b-4efc-aadc-ad5f3c50688a', 'OFFICECHILD', 'Block all Office applications from creating child processes', 'High', ['T1204.002', 'T1566.001', 'T1059'], 1, [1, 6], S, 'Medium',
     'Breaks Office add-ins and macros that legitimately spawn processes. Enforced only when Office is installed under Program Files.'),
    ('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', 'EMAILEXE', 'Block executable content from email client and webmail', 'High', ['T1566.001'], 1, [1, 6], S, 'Low',
     'Rarely breaks legitimate workflows.'),
    ('5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'OBFUSCATED', 'Block execution of potentially obfuscated scripts', 'High', ['T1027', 'T1059.001'], 1, [1, 6], S, 'Medium',
     'Requires cloud-delivered protection. Occasionally flags minified or packed admin scripts.'),
    ('d3e037e1-3eb8-44c8-a917-57927947596d', 'JSVBSDL', 'Block JavaScript or VBScript from launching downloaded executable content', 'High', ['T1059.007', 'T1059.005', 'T1105'], 1, [1, 6], S, 'Low',
     'Breaks old web-based installers and logon scripts that download and run a program. Warn mode is supported (Microsoft lists only the LSASS and Office injection rules as unsupported).'),
    ('3b576869-a4ec-4529-8536-b80a7769e899', 'OFFICEEXE', 'Block Office applications from creating executable content', 'High', ['T1204.002', 'T1566.001'], 1, [1, 6], S, 'Low',
     'Not affected by the Office install location.'),
    ('75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', 'OFFICEINJ', 'Block Office applications from injecting code into other processes', 'Medium', ['T1055'], 1, [1], S, 'Medium',
     'Requires restarting Microsoft 365 Apps. Known incompatibilities include BeyondTrust Privilege Guard and Heimdal. Warn mode is not supported.'),
    ('26190899-1602-49e8-8b27-eb1d0a1ce869', 'OFFICECOMM', 'Block Office communication application from creating child processes', 'Medium', ['T1566.001', 'T1204.002'], 1, [1, 6], S, 'Low',
     'Applies to Outlook. Enforced only when Office is installed under Program Files.'),
    ('7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 'ADOBECHILD', 'Block Adobe Reader from creating child processes', 'Medium', ['T1204.002', 'T1203'], 1, [1, 6], S, 'Low',
     'Rarely breaks legitimate workflows.'),
    ('92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', 'WIN32API', 'Block Win32 API calls from Office macros', 'Medium', ['T1106', 'T1204.002'], 1, [1, 6], S, 'Medium',
     'Breaks legacy VBA that declares Win32 APIs. Client-only rule.'),
    ('d1e49aac-8f56-4280-b9ba-993a6d77406c', 'PSEXECWMI', 'Block process creations originating from PSExec and WMI commands', 'Medium', ['T1569.002', 'T1047'], 1, [1, 2, 6], S, 'High',
     'Configuration Manager depends heavily on WMI and breaks under this rule. Use audit mode (2) on SCCM-managed devices.'),
    ('b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'USB', 'Block untrusted and unsigned processes that run from USB', 'Medium', ['T1091'], 1, [1, 6], S, 'Low',
     'Files can still be copied from USB; only execution is blocked.'),
    ('c1db55ab-c21a-4637-bb3f-a12568109d35', 'RANSOM', 'Use advanced protection against ransomware', 'High', ['T1486'], 1, [1, 6], S, 'Medium',
     'Requires cloud-delivered protection. May temporarily block benign unknown files.'),
    ('33ddedf1-c6e0-47cb-833e-de6133960387', 'SAFEMODE', 'Block rebooting machine in Safe Mode', 'Medium', ['T1688'], 1, [1, 6], S, 'Low',
     'Ransomware reboots into Safe Mode to run with AV off. Safe Mode stays reachable from WinRE.'),
    ('c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', 'COPIEDTOOLS', 'Block use of copied or impersonated system tools', 'Medium', ['T1036.003'], 2, [1, 2, 6], S, 'Medium',
     'Heuristic rule that can block legitimate third-party executables, so the recommended mode here is audit (2).'),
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
chk('FW-ENABLED', 'FW', 'Windows Firewall on for all profiles', 'Critical', ['T1686.003'],
    'A disabled firewall profile exposes every listening service (SMB, RPC, RDP, third-party agents) to the local network. Turning the firewall off is a common pre-ransomware step.',
    'Enabled = True on Domain, Private and Public', 'On (not configured = on)', 'Low', 'No breakage for outbound traffic. Inbound allow rules still apply.', E,
    targets=[fw(p, 'Enabled', 'True', cmp='in', ok=['True']) for p in PROFILES], toggle='Firewall on (all profiles)', applies=WINFW,
    basis='INFERENCE: Get-NetFirewallProfile ActiveStore values')
chk('FW-INBOUND', 'FW', 'Firewall blocks unsolicited inbound by default', 'High', ['T1686.003', 'T1021'],
    'With the default inbound action set to Allow, the firewall stops filtering inbound connections that no rule covers.',
    'DefaultInboundAction = Block on all profiles', 'Block (not configured = block)', 'Low', 'No breakage unless a service relied on the permissive default.', E,
    targets=[fw(p, 'DefaultInboundAction', 'Block', cmp='in', ok=['Block']) for p in PROFILES], applies=WINFW,
    basis='INFERENCE: Get-NetFirewallProfile ActiveStore values')
chk('FW-LOGDROP', 'FW', 'Firewall logs dropped packets', 'Low', ['T1046'],
    'Dropped-packet logs show internal scanning and lateral-movement attempts that never reached a service, which is evidence that otherwise doesn\'t exist.',
    'LogBlocked = True, LogMaxSizeKilobytes >= 16384 on all profiles', 'Logging off, 4 MB', 'Low', 'Writes %SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log.', E,
    targets=[fw(p, 'LogBlocked', 'True', cmp='in', ok=['True']) for p in PROFILES] +
            [fw(p, 'LogMaxSizeKilobytes', 16384, cmp='ge') for p in PROFILES], applies=WINFW,
    basis='INFERENCE: CIS Windows benchmark firewall logging recommendations')
chk('FW-RULES', 'FW', 'No risky non-default inbound allow rules', 'Medium', ['T1686.003', 'T1021'],
    'Third-party or hand-made inbound allow rules (especially for programs in user-writable folders, or open to Any on the Public profile) punch holes that attackers use for C2 listeners and lateral movement.',
    'Inbound allow rules limited to known applications and scoped addresses.', 'Built-in rule groups only', 'None',
    'Review the Firewall rules list on the Running & Persistence tab.', N, eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: NetSecurity cmdlets (Get-NetFirewallRule plus filters); a rule is non-built-in when its Group is not an indirect @resource string')

# =========================================================== NET
chk('NET-SMB1SRV', 'NET', 'SMBv1 server protocol disabled', 'Critical', ['T1210'],
    'SMBv1 is the transport for EternalBlue-class wormable exploits (WannaCry, NotPetya) and offers no pre-auth integrity.',
    'EnableSMB1Protocol = False', 'Disabled on clean installs since Windows 10 1709', 'Low', 'Breaks only very old devices (XP-era NAS, old scanners).', E,
    targets=[smb('Server', 'EnableSMB1Protocol', False, def_=False)], toggle='SMBv1 off', admin=True,
    basis='VERIFIED: SMB security hardening', refs=[R_SMBHARD])
chk('NET-SMB1FEAT', 'NET', 'SMB 1.0/CIFS optional feature removed', 'High', ['T1210'],
    'Removing the SMB1 feature takes the SMBv1 client and server binaries out of play entirely.',
    'Feature SMB1Protocol disabled', 'Not installed on clean installs', 'Low', 'Requires restart.', E,
    targets=[feat('SMB1Protocol')], admin=True, reboot=True, basis='VERIFIED: SMB security hardening', refs=[R_SMBHARD])
chk('NET-SMBSIGNSRV', 'NET', 'SMB server requires signing', 'High', ['T1557.001'],
    'Without required signing, relayed NTLM authentication can be replayed against this host\'s SMB server (ntlmrelayx-style attacks).',
    'RequireSecuritySignature = True (server)', 'Required on 24H2+ Pro/Enterprise/Education; not required on Home or older builds', 'Low',
    'Minor throughput cost. Very old clients that cannot sign fail to connect.', E,
    targets=[smb('Server', 'RequireSecuritySignature', True, def_=False,
                 defRules=[{'minBuild': 26100, 'notFamilies': ['Home'], 'def': True}])],
    toggle='SMB signing required', admin=True, basis='VERIFIED: Control SMB signing behavior (24H2 Ent/Pro/Edu require inbound and outbound)',
    refs=[R_SMBSIGN, R_SMBHARD])
chk('NET-SMBSIGNCLI', 'NET', 'SMB client requires signing', 'High', ['T1557.001'],
    'Client-side signing stops a rogue or relaying SMB server from tampering with sessions this host opens.',
    'RequireSecuritySignature = True (client)', 'Required on 24H2+ Pro/Enterprise/Education', 'Medium',
    'Third-party NAS devices without signing support (or with guest-only shares) stop working.', S,
    targets=[smb('Client', 'RequireSecuritySignature', True, def_=False,
                 defRules=[{'minBuild': 26100, 'notFamilies': ['Home'], 'def': True}])],
    admin=True, basis='VERIFIED: Control SMB signing behavior', refs=[R_SMBSIGN])
chk('NET-SMBGUEST', 'NET', 'SMB insecure guest logons blocked', 'Medium', ['T1557', 'T1105'],
    'Guest fallback lets the client connect to a rogue SMB server with no authentication, so a man-in-the-middle can serve malicious files.',
    'AllowInsecureGuestAuth = 0', 'Blocked on Enterprise/Education, and on Pro from 24H2; still allowed on Home', 'Medium',
    'Guest-only NAS shares stop working; configure an account on the NAS instead.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'AllowInsecureGuestAuth', 0, eff=0, unsetFn='Get-PlSmbGuestLocal',
                 effRules=[{'maxBuild': 16298, 'eff': 1}, {'families': ['Home'], 'eff': 1}, {'families': ['Pro'], 'maxBuild': 26099, 'eff': 1}])],
    basis='VERIFIED: SMB insecure guest auth defaults (Enterprise and Education off from Windows 10 1709; Pro off from 24H2; Home still on), and that Set-SmbClientConfiguration -EnableInsecureGuestLogons turns them on without the policy', refs=[R_SMBGUEST, R_SMBHARD])
chk('NET-NULLSESS', 'NET', 'Anonymous (null session) access to shares and pipes restricted', 'Medium', ['T1135', 'T1087.001'],
    'Null sessions let unauthenticated users enumerate shares and named pipes.',
    'RestrictNullSessAccess = 1; NullSessionShares empty', 'Restricted', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters', 'RestrictNullSessAccess', 1, eff=1),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters', 'NullSessionShares', None, type='MultiString', cmp='empty')],
    basis='INFERENCE: CIS "Network access" security options')
chk('NET-LLMNR', 'NET', 'LLMNR (multicast name resolution) disabled', 'High', ['T1557.001'],
    'Any host on the segment can answer LLMNR queries. Responder-style tools poison them to capture NetNTLMv2 hashes or relay authentication. It is the most common internal-network credential capture.',
    'EnableMulticast = 0', 'Enabled (policy not configured)', 'Low', 'Only affects networks that depend on LLMNR for name resolution, which is rare where DNS works.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0, eff=1)], toggle='LLMNR off',
    basis='INFERENCE: "Turn off multicast name resolution" policy value; Microsoft is ramping LLMNR down', refs=[R_NBNS])
chk('NET-NBTNS', 'NET', 'NetBIOS name resolution disabled in the DNS client', 'High', ['T1557.001'],
    'NBT-NS broadcast queries are the second protocol Responder poisons. Windows 11 lets the DNS client stop issuing them.',
    'EnableNetbios = 0, in the policy where one is set', 'Not set: off on public networks, used on others (as 2)', 'Low', 'Legacy name resolution of devices without DNS entries stops working.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableNetbios', 0, eff=2, policy=(HK_DNSPOL, 'EnableNetbios')),
             reg(HK_DNSPOL, 'EnableNetbios', 0, eff=2, local=(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableNetbios'))],
    toggle='NetBIOS name resolution off', applies={'minBuild': 22621},
    basis='VERIFIED: Microsoft Networking blog (0 disabled, 1 allowed, 2 disabled on public networks; introduced in the Windows Insider builds of April 2022); Policy CSP ADMX_DnsClient DNS_Netbios (by default the DNS client disables NetBIOS name resolution on public networks, and it uses the local setting only while the policy is not configured; applicable OS: Windows Insider Preview only, read 2026-12-12); the value name of the policy is in DnsClient.admx; INFERENCE: first build 22621 (Windows 11 22H2), the release those Insider builds became, as neither page names a build', refs=[R_NBNS, R_DNSCLIENTCSP])
chk('NET-NETBT', 'NET', 'NetBIOS over TCP/IP disabled on every interface', 'Medium', ['T1557.001', 'T1046'],
    'NetBT keeps UDP 137/138 and TCP 139 open and answers name queries. Disabling it per interface removes the listener and the poisoning surface.',
    'NetbiosOptions = 2 on every Tcpip_{GUID} interface', '0 (use DHCP setting)', 'Medium',
    'Breaks name resolution and SMB browsing with legacy devices that only speak NetBIOS. New adapters added later need re-hardening.', S,
    targetsFn='Get-PlNetbiosTargets', reboot=True,
    dynAllow=[{'kind': 'Registry', 'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_\{[0-9A-Fa-f-]{36}\}$', 'name': 'NetbiosOptions'}],
    basis='INFERENCE: NetBT per-interface NetbiosOptions (0 DHCP, 1 enabled, 2 disabled)')
chk('NET-NODETYPE', 'NET', 'NetBT node type P-node (no broadcasts)', 'Low', ['T1557.001'],
    'P-node uses WINS point-to-point queries only and never broadcasts name queries that can be poisoned.',
    'NodeType = 2', 'Broadcast or hybrid (not configured)', 'Low', 'Requires restart. No effect when NetBT is disabled.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', 2, eff=None, absentStatus='Fail')], reboot=True,
    basis='INFERENCE: MS Security Guide "NetBT NodeType configuration"')
chk('NET-MDNS', 'NET', 'mDNS resolver disabled', 'Medium', ['T1557.001'],
    'Responder also poisons multicast DNS. Disabling the DNS client mDNS resolver stops this host from trusting mDNS answers.',
    'EnableMDNS = 0', 'Enabled', 'Medium',
    'Breaks discovery of printers, casting targets and .local names. Microsoft prefers blocking inbound "mDNS (UDP-In)" firewall rules, because other resolvers ignore this value.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'EnableMDNS', 0, eff=1)], applies={'minBuild': 15063},
    basis='INFERENCE: community-documented value; Microsoft confirms a registry switch exists but recommends firewall rules; the DNS client resolves mDNS from Windows 10 1703', refs=[R_MDNS])
chk('NET-WPAD', 'NET', 'WinHTTP proxy auto-discovery (WPAD) disabled', 'High', ['T1557', 'T1187'],
    'An attacker who answers WPAD lookups (DNS/LLMNR/NBT-NS) can push a malicious proxy config, intercept HTTP and harvest NTLM authentication.',
    'DisableWpad = 1', 'WPAD enabled', 'Medium',
    'Networks that rely on WPAD discovery for proxy configuration must set the proxy explicitly (GPO/PAC URL). Requires Windows 10 1809 or later.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'DisableWpad', 1, eff=0)],
    applies={'minBuild': 17763}, basis='VERIFIED: How to disable HTTP proxy features (Windows 10 1809+)', refs=[R_WPAD])
chk('NET-SRCROUTE', 'NET', 'IP source routing disabled', 'Low', ['T1557'],
    'Source-routed packets let a sender dictate the path traffic takes back, which supports spoofing and filter evasion.',
    'DisableIPSourceRouting = 2 (IPv4 and IPv6)', 'Not configured', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'DisableIPSourceRouting', 2, eff=None, absentStatus='Fail'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', 2, eff=None, absentStatus='Fail')],
    basis='INFERENCE: MSS settings in CIS/MS Security Guide')
chk('NET-ICMPREDIR', 'NET', 'ICMP redirects ignored', 'Low', ['T1557'],
    'Forged ICMP redirects can override routes and steer traffic through an attacker host.',
    'EnableICMPRedirect = 0', 'Accepted (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'EnableICMPRedirect', 0, eff=1)],
    basis='INFERENCE: MSS settings in CIS/MS Security Guide')
chk('NET-NAMERELEASE', 'NET', 'NetBIOS name release requests ignored', 'Low', ['T1498'],
    'Unauthenticated name-release packets can knock this host off its NetBIOS name.',
    'NoNameReleaseOnDemand = 1', 'Honored', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NoNameReleaseOnDemand', 1, eff=0)],
    basis='INFERENCE: MSS settings in CIS')
chk('NET-WEBCLIENT', 'NET', 'WebClient (WebDAV) service disabled', 'Medium', ['T1187', 'T1557.001'],
    'The WebDAV client lets attackers coerce HTTP-based NTLM authentication from this host (PetitPotam/PrinterBug over WebDAV) and relay it to LDAP or AD CS. It also enables WebDAV-hosted payload delivery.',
    'WebClient start type Disabled', 'Manual (trigger start)', 'Medium', 'Breaks SharePoint "Open with Explorer", mapped WebDAV drives and some Office co-authoring paths.', S,
    targets=[svc('WebClient', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')], toggle='WebDAV client off', admin=False,
    basis='INFERENCE: WebDAV coercion research; service name WebClient')
chk('NET-SPOOLREMOTE', 'NET', 'Print Spooler does not accept remote client connections', 'High', ['T1210', 'T1068'],
    'A workstation spooler listening for remote RPC exposes PrintNightmare-class bugs and the PrinterBug authentication-coercion primitive to the network.',
    'RegisterSpoolerRemoteRpcEndPoint = 2', 'Accepts client connections (1)', 'Low',
    'This workstation can no longer share printers. Local printing still works. Restart the Spooler service or reboot to apply.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers', 'RegisterSpoolerRemoteRpcEndPoint', 2, eff=1)],
    toggle='Spooler remote connections off', reboot=True,
    basis='INFERENCE: "Allow Print Spooler to accept client connections" policy (1 allow, 2 deny)')
# The updates that made two print protections the default. Before them an unset value left the path open.
_B2021_08 = {'date': '2021-08-10', 'builds': [
    {'build': 14393, 'ubr': 4583, 'kb': 'KB5005043'}, {'build': 17763, 'ubr': 2114, 'kb': 'KB5005030'},
    {'build': 18363, 'ubr': 1734, 'kb': 'KB5005031'}, {'build': 19041, 'ubr': 1165, 'kb': 'KB5005033'},
    {'build': 19042, 'ubr': 1165, 'kb': 'KB5005033'}, {'build': 19043, 'ubr': 1165, 'kb': 'KB5005033'}]}
_B2021_09 = {'date': '2021-09-14', 'builds': [
    {'build': 14393, 'ubr': 4651, 'kb': 'KB5005573'}, {'build': 17763, 'ubr': 2183, 'kb': 'KB5005568'},
    {'build': 18363, 'ubr': 1801, 'kb': 'KB5005566'}, {'build': 19041, 'ubr': 1237, 'kb': 'KB5005565'},
    {'build': 19042, 'ubr': 1237, 'kb': 'KB5005565'}, {'build': 19043, 'ubr': 1237, 'kb': 'KB5005565'}]}
chk('NET-POINTPRINT', 'NET', 'Point and Print driver installs restricted to administrators', 'High', ['T1068'],
    'Unrestricted Point and Print lets standard users install (malicious or vulnerable) printer drivers that run as SYSTEM, which is the PrintNightmare local-escalation path.',
    'RestrictDriverInstallationToAdministrators = 1; NoWarningNoElevationOnInstall and UpdatePromptSettings absent or 0', 'Admins only since the August 2021 updates', 'Low',
    'Users need an admin, or an approved print-server list, to add printers with new drivers.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 1, eff=0, effRules=[{'minUpdate': _B2021_08, 'eff': 1}]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', None, eff=0, cmp='in', ok=[0]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5005652 / KB5005010; the builds from the page of each update of August 10, 2021', refs=[R_PNP, R_PNP2])
chk('NET-HOSTS', 'NET', 'Hosts file contains no suspicious entries', 'Medium', ['T1685', 'T1565.001'],
    'Malware edits the hosts file to block AV/EDR update and telemetry endpoints, or to redirect banking and login domains.',
    'No active entries, or only documented internal mappings', 'Comments only', 'None', 'Read-only. Entries are listed on the Running & Persistence tab.', N,
    eval_='Test-PlHostsFile', basis='INFERENCE: %SystemRoot%\\System32\\drivers\\etc\\hosts')
chk('NET-PROXY', 'NET', 'System and user proxy configuration (review)', 'Low', ['T1090', 'T1557'],
    'An unexpected proxy or PAC URL routes web traffic through an interception point. Attackers and adware set them silently.',
    'Proxy settings match your organization\'s design', 'Direct connection', 'None', 'Read-only.', N,
    eval_='Test-PlProxy', info=True, basis='INFERENCE: WinINet Internet Settings and WinHttpSettings blob')
chk('NET-MSMQ', 'NET', 'Message Queuing (MSMQ) not running', 'Medium', ['T1210'],
    'MSMQ listens on TCP 1801 and has had critical pre-auth RCE (CVE-2023-21554 "QueueJumper"). It is rarely needed on workstations.',
    'MSMQ service absent or disabled', 'Not installed', 'Medium', 'Applications that use MSMQ stop working.', S,
    targets=[svc('MSMQ', 'Disabled', 'Stopped', okStart=['Disabled'])], basis='INFERENCE: MSMQ service name')
chk('NET-IIS', 'NET', 'IIS web server not running on this workstation', 'Medium', ['T1190', 'T1505.003'],
    'A web server on a workstation is non-default attack surface and a common web-shell host.',
    'W3SVC absent or disabled', 'Not installed', 'Medium', 'Breaks locally hosted web apps.', S,
    targets=[svc('W3SVC', 'Disabled', 'Stopped', okStart=['Disabled'])], basis='INFERENCE: IIS service name W3SVC')
chk('NET-LEGACYFEAT', 'NET', 'Legacy network clients not installed (Telnet, TFTP, Simple TCP/IP)', 'Low', ['T1105', 'T1048'],
    'Telnet and TFTP clients are cleartext transfer tools used to stage payloads and exfiltrate data. Simple TCP/IP services open legacy listeners.',
    'TelnetClient, TFTP, SimpleTCP features disabled', 'Not installed', 'Low', 'No impact unless someone uses these tools.', E,
    targets=[feat('TelnetClient'), feat('TFTP'), feat('SimpleTCP')], admin=True,
    basis='INFERENCE: Windows optional feature names')
chk('NET-LPRFEAT', 'NET', 'Line printer (LPR and LPD) components not installed', 'Low', ['T1210'],
    'The LPD print service listens on TCP 515 and the LPR port monitor prints to such listeners, both without authentication or encryption. Microsoft lists them as deprecated.',
    'LPD Print Service and LPR Port Monitor features disabled', 'Not installed', 'Low', 'Printing to or from UNIX-style LPR queues stops.', N,
    targets=[feat('Printing-Foundation-LPDPrintService'), feat('Printing-Foundation-LPRPortMonitor')], admin=True,
    basis='VERIFIED: Windows deprecated features list (line printer daemon protocol); INFERENCE: Windows optional feature names',
    refs=['https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'])
chk('NET-SNMPFEAT', 'NET', 'SNMP service not installed', 'Low', ['T1602.001', 'T1040'],
    'The Windows SNMP service answers SNMP v1 and v2c, whose community strings cross the network in clear text and often stay at their defaults. It exposes the configuration of the PC to anyone who can reach it.',
    'SNMP capability, or on Windows 10 1803 and older the SNMP feature, not installed', 'Not installed', 'Low', 'Monitoring systems that poll this PC over SNMP no longer get answers.', N,
    targets=[feat('SNMP.Client~~~~0.0.1.0'), feat('SNMP')], admin=True,
    basis='INFERENCE: Windows capability name, and the name of the optional feature it replaced in Windows 10 1809; SNMP v1 and v2c send community strings unencrypted')
chk('NET-TLSLEGACY', 'NET', 'TLS 1.0 and TLS 1.1 disabled (client and server)', 'Medium', ['T1557', 'T1040'],
    'Legacy TLS versions allow downgrade and weak-cipher attacks. Microsoft has deprecated them, and the 26H2 baseline drops TLS 1.1.',
    'Enabled = 0 and DisabledByDefault = 1 for TLS 1.0/1.1 Client and Server', 'Enabled on in-market Windows 11 builds', 'Medium',
    'Old applications, devices and SQL/ODBC drivers that only speak TLS 1.0/1.1 fail (Schannel event 36871). Restart required.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\%s\%s' % (v, s), n, val, eff=dv)
             for v in ('TLS 1.0', 'TLS 1.1') for s in ('Client', 'Server')
             for n, val, dv in (('Enabled', 0, 1), ('DisabledByDefault', 1, 0))],
    reboot=True, basis='VERIFIED: TLS 1.0 and TLS 1.1 deprecation in Windows (registry locations; in-market builds still enabled)',
    refs=[R_TLS, R_TLSBLOG, R_BASE26])
chk('NET-SSL3', 'NET', 'SSL 2.0 and SSL 3.0 disabled', 'Low', ['T1557'],
    'SSL 3.0 is vulnerable to POODLE. Both protocols should stay disabled.',
    'Enabled = 0 for SSL 2.0/3.0 Client and Server', 'Disabled on current Windows', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\%s\%s' % (v, s), 'Enabled', 0, eff=0)
             for v in ('SSL 2.0', 'SSL 3.0') for s in ('Client', 'Server')],
    reboot=True, basis='INFERENCE: Schannel protocol registry layout (same as TLS keys)', refs=[R_TLS])
chk('NET-NTLMV2', 'NET', 'LAN Manager authentication: NTLMv2 only, refuse LM and NTLM', 'High', ['T1557.001', 'T1110.002'],
    'LM/NTLMv1 responses can be cracked or relayed trivially. Level 5 makes this host send NTLMv2 only and refuse LM/NTLMv1 when acting as a server. NTLMv1 is removed from 24H2+, but the policy still governs older peers.',
    'LmCompatibilityLevel = 5', 'Not defined (behaves as 3: send NTLMv2 only)', 'Low', 'Breaks only devices that require LM/NTLMv1.', E,
    targets=[reg(HK_LSA, 'LmCompatibilityLevel', 5, eff=3)],
    basis='VERIFIED: removed features list (NTLMv1 removed from Windows 11 24H2); INFERENCE: Microsoft guidance and baselines set LmCompatibilityLevel 5', refs=[R_REMOVED])
chk('NET-NTLMSEC', 'NET', 'NTLM SSP minimum session security: NTLMv2 + 128-bit', 'Medium', ['T1557.001'],
    'Requiring NTLMv2 session security and 128-bit encryption prevents downgrade of NTLM-based sessions.',
    'NTLMMinClientSec and NTLMMinServerSec = 537395200, or with more requirements set', '536870912 (128-bit only)', 'Low', 'Breaks only very old clients.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'NTLMMinClientSec', 537395200, eff=536870912, cmp='bits'),
             reg(HK_LSA + r'\MSV1_0', 'NTLMMinServerSec', 537395200, eff=536870912, cmp='bits')],
    basis='INFERENCE: CIS "Network security: Minimum session security for NTLM SSP"')
chk('NET-NTLMAUDIT', 'NET', 'NTLM usage auditing enabled', 'Low', ['T1557.001', 'T1550.002'],
    'Auditing incoming and outgoing NTLM gives you an inventory of NTLM dependencies before you restrict it, and catches relay and pass-the-hash attempts.',
    'AuditReceivingNTLMTraffic = 2; RestrictSendingNTLMTraffic = 1 (audit)', 'Not configured', 'Low', 'Audit only; events go to the NTLM operational log.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'AuditReceivingNTLMTraffic', 2, eff=0),
             reg(HK_LSA + r'\MSV1_0', 'RestrictSendingNTLMTraffic', 1, eff=0, cmp='in', ok=[1, 2])],
    basis='INFERENCE: CIS NTLM auditing settings', refs=[R_BASE25])
chk('NET-ANON', 'NET', 'Anonymous SAM account and share enumeration blocked', 'Medium', ['T1087.001', 'T1135'],
    'Anonymous enumeration hands an unauthenticated attacker the list of local accounts and shares.',
    'RestrictAnonymousSAM = 1, RestrictAnonymous = 1, EveryoneIncludesAnonymous = 0', 'SAM restricted; shares not restricted', 'Low',
    'Very old applications that browse anonymously may fail.', E,
    targets=[reg(HK_LSA, 'RestrictAnonymousSAM', 1, eff=1), reg(HK_LSA, 'RestrictAnonymous', 1, eff=0, cmp='in', ok=[1, 2]),
             reg(HK_LSA, 'EveryoneIncludesAnonymous', 0, eff=0)],
    basis='INFERENCE: CIS "Network access" security options')
chk('NET-REMOTESAM', 'NET', 'Remote SAM calls restricted to Administrators', 'Low', ['T1087.001', 'T1087.002'],
    'Restricting remote SAM-R calls stops domain users from enumerating local accounts and group memberships (BloodHound-style collection).',
    'RestrictRemoteSAM = O:BAG:BAD:(A;;RC;;;BA)', 'Equivalent behavior by default since Windows 10 1607', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'RestrictRemoteSAM', 'O:BAG:BAD:(A;;RC;;;BA)', type='String', eff='O:BAG:BAD:(A;;RC;;;BA)')],
    basis='INFERENCE: CIS "Network access: Restrict clients allowed to make remote calls to SAM"')
chk('NET-SHARES', 'NET', 'No unexpected shares or Everyone-writable shares', 'Medium', ['T1135', 'T1039', 'T1021.002'],
    'Shares beyond the defaults (ADMIN$, C$, IPC$, print$), especially writable by Everyone, expose data and give ransomware a lateral write path.',
    'Only default administrative shares', 'ADMIN$, C$ (per drive), IPC$', 'None', 'Read-only. Shares are listed on the Running & Persistence tab.', N,
    eval_='Test-PlInventoryFinding', stage='Post', basis='INFERENCE: Get-SmbShare / Get-SmbShareAccess')
chk('NET-ADMINSHARES', 'NET', 'Automatic administrative shares disabled', 'Medium', ['T1021.002', 'T1570'],
    'C$ and ADMIN$ give any local administrator credential remote file system access, which PsExec-style lateral movement and ransomware deployment use.',
    'AutoShareWks = 0', 'Created automatically', 'High',
    'Breaks remote management tools that depend on admin shares (SCCM, PsExec, many RMMs, remote deployment). Use only on standalone or tightly managed hosts.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'AutoShareWks', 0, eff=1)], reboot=True,
    basis='INFERENCE: LanmanServer AutoShareWks')
chk('NET-LDAPSIGN', 'NET', 'LDAP client signing at least negotiated', 'Low', ['T1557'],
    'Unsigned LDAP binds from this client can be tampered with or relayed.',
    'LDAPClientIntegrity >= 1', 'Negotiate signing (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\LDAP', 'LDAPClientIntegrity', 1, eff=1, cmp='ge')], applies=DOMAIN,
    basis='INFERENCE: CIS "Network security: LDAP client signing requirements"')
chk('NET-UNCHARDEN', 'NET', 'Hardened UNC paths for SYSVOL and NETLOGON', 'Medium', ['T1557'],
    'Requires mutual authentication and integrity when the client fetches Group Policy scripts and settings, so a spoofed server cannot push malicious policy (MS15-011).',
    'RequireMutualAuthentication=1, RequireIntegrity=1 for \\\\*\\SYSVOL and \\\\*\\NETLOGON', 'Applied by default on Windows 10+', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', r'\\*\%s' % share,
                 'RequireMutualAuthentication=1, RequireIntegrity=1', type='String', cmp='eqns',
                 eff='RequireMutualAuthentication=1, RequireIntegrity=1') for share in ('SYSVOL', 'NETLOGON')],
    applies=DOMAIN, basis='INFERENCE: MS15-011 hardened UNC path policy')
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
chk('RA-RDP', 'RA', 'Remote Desktop disabled', 'High', ['T1021.001', 'T1133'],
    'RDP is a top ransomware initial-access and lateral-movement channel, both brute-forced from the internet and abused with stolen credentials.',
    'fDenyTSConnections = 1, in the policy where one is set', 'Disabled (1)', 'High', 'Remote Desktop into this machine stops working. RDP sessions in progress are not dropped.', S,
    targets=[reg(HK_TS, 'fDenyTSConnections', 1, def_=1, eff=1, off=0, policy=(HK_TSPOL, 'fDenyTSConnections')),
             reg(HK_TSPOL, 'fDenyTSConnections', 1, eff=1, off=0, local=(HK_TS, 'fDenyTSConnections'))], toggle='Remote Desktop off',
    basis='VERIFIED: fDenyTSConnections (0 turns Remote Desktop on, 1 off; RDP troubleshooting page), and that Remote Desktop uses the setting of the PC only while the policy "Allow users to connect remotely by using Remote Desktop Services" is not configured (Policy CSP RemoteDesktopServices; the value name of the policy is in TerminalServer.admx)',
    refs=[R_RDPTROUBLE, R_RDSCSP])
chk('RA-RDPNLA', 'RA', 'Remote Desktop requires Network Level Authentication', 'High', ['T1021.001', 'T1110'],
    'Without NLA, unauthenticated users reach the full logon screen, which allows pre-auth exploits (BlueKeep class) and username harvesting.',
    'UserAuthentication = 1, in the policy where one is set', 'Required (1)', 'Low', 'Very old RDP clients cannot connect.', E,
    targets=[reg(HK_TS + r'\WinStations\RDP-Tcp', 'UserAuthentication', 1, def_=1, eff=1, policy=(HK_TSPOL, 'UserAuthentication')),
             reg(HK_TSPOL, 'UserAuthentication', 1, eff=1, local=(HK_TS + r'\WinStations\RDP-Tcp', 'UserAuthentication'))],
    basis='VERIFIED: Policy CSP ADMX_TerminalServer (UserAuthentication under the Terminal Services policy key; the local setting is enforced only while the policy is not configured); INFERENCE: RDP-Tcp UserAuthentication, the local setting',
    refs=[R_TSCSP])
chk('RA-RDPTLS', 'RA', 'Remote Desktop uses TLS and high encryption', 'Low', ['T1557', 'T1021.001'],
    'Forcing the TLS security layer and High encryption prevents downgrade to native RDP encryption.',
    'SecurityLayer = 2, MinEncryptionLevel = 3 or higher, by policy or in the settings of the listener', 'Negotiate', 'Low', 'Legacy RDP clients may fail.', E,
    targets=[reg(HK_TSPOL, 'SecurityLayer', 2, eff=1, unset=(HK_TS + r'\WinStations\RDP-Tcp', 'SecurityLayer', True)),
             reg(HK_TSPOL, 'MinEncryptionLevel', 3, eff=2, cmp='ge', unset=(HK_TS + r'\WinStations\RDP-Tcp', 'MinEncryptionLevel', True))],
    applies={'notFamilies': ['Home'], 'why': 'Home editions cannot accept Remote Desktop connections.'},
    basis='INFERENCE: CIS Remote Desktop Services security settings; the values of the same names under WinStations\\RDP-Tcp, which count while the policy is not configured; 4 (FIPS) is stricter than 3; VERIFIED: Remote Desktop host needs Pro, Enterprise or Education')
chk('RA-RDPPORT', 'RA', 'Remote Desktop listening port (review)', 'Info', ['T1021.001', 'T1571'],
    'A changed RDP port is obscurity, not security. On a machine you didn\'t configure, it can also mean someone set up hidden remote access.',
    'Port documented', '3389', 'None', 'Informational.', N,
    targets=[reg(HK_TS + r'\WinStations\RDP-Tcp', 'PortNumber', 3389, def_=3389, eff=3389, readonly=True)], info=True,
    basis='INFERENCE: RDP-Tcp PortNumber')
chk('RA-ASSIST', 'RA', 'Remote Assistance disabled', 'Medium', ['T1219', 'T1021'],
    'Remote Assistance and unsolicited offers give another party interactive control of the session. It is abused in tech-support scams.',
    'fAllowToGetHelp = 0, in the policy where one is set; fAllowUnsolicited = 0', 'Solicited Remote Assistance allowed', 'Low', 'Remote Assistance invitations stop working (Quick Assist is separate).', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance', 'fAllowToGetHelp', 0, eff=1, policy=(HK_TSPOL, 'fAllowToGetHelp')),
             reg(HK_TSPOL, 'fAllowToGetHelp', 0, eff=1, local=(r'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance', 'fAllowToGetHelp')),
             reg(HK_TSPOL, 'fAllowUnsolicited', 0, eff=0)],
    toggle='Remote Assistance off',
    basis='VERIFIED: Policy CSP RemoteAssistance (fAllowToGetHelp and fAllowUnsolicited under the Terminal Services policy key; users decide in System Properties only while the solicited policy is not configured); INFERENCE: fAllowToGetHelp under Control\\Remote Assistance, the local setting',
    refs=[R_RACSP])
chk('RA-WINRM', 'RA', 'WinRM (PowerShell remoting) service not running', 'Medium', ['T1021.006'],
    'WinRM gives remote command execution to anyone with valid admin credentials, so it is a standard lateral-movement path.',
    'WinRM disabled and stopped', 'Manual (stopped) on client SKUs', 'High',
    'Breaks PowerShell remoting, Intune/SCCM features and remote management tools that use WS-Man.', S,
    targets=[svc('WinRM', 'Disabled', 'Stopped', okStart=['Disabled', 'Manual'], okStatus=['Stopped'], defStart='Manual')],
    toggle='WinRM off', basis='INFERENCE: WinRM service')
# What winrm set and Set-Item WSMan: write, read while the policy of the same setting is not configured (1.34.0).
HK_WSMAN = r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
chk('RA-WINRMAUTH', 'RA', 'WinRM disallows Basic auth and unencrypted traffic', 'Medium', ['T1021.006', 'T1557'],
    'Basic authentication sends reusable credentials and unencrypted WinRM exposes command content on the wire.',
    'Client and Service AllowBasic = 0, AllowUnencryptedTraffic = 0; Service DisableRunAs = 1', 'Client Basic allowed', 'Low',
    'Scripts that use -Authentication Basic over HTTP stop working.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowBasic', 0, eff=1, unset=(HK_WSMAN + r'\Client', 'auth_basic')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client', 'AllowUnencryptedTraffic', 0, eff=0, unset=(HK_WSMAN + r'\Client', 'allow_unencrypted')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowBasic', 0, eff=0, unset=(HK_WSMAN + r'\Service', 'auth_basic')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'AllowUnencryptedTraffic', 0, eff=0, unset=(HK_WSMAN + r'\Service', 'allow_unencrypted')),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service', 'DisableRunAs', 1, eff=0)],
    basis='INFERENCE: CIS/STIG WinRM policy values; auth_basic and allow_unencrypted under CurrentVersion\\WSMAN, where winrm set keeps the setting of the PC (both names are in WsmSvc.dll)')
chk('RA-SSHD', 'RA', 'OpenSSH server not running', 'Medium', ['T1021.004'],
    'An SSH server gives remote shell access and port forwarding. It is non-default on Windows clients.',
    'sshd absent or disabled', 'Not installed', 'High', 'Breaks SSH access to this machine.', S,
    targets=[svc('sshd', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')], toggle='SSH server off',
    basis='INFERENCE: OpenSSH Server service name sshd')
chk('RA-REMREG', 'RA', 'Remote Registry service disabled', 'Medium', ['T1012', 'T1112'],
    'Remote Registry allows remote reading and writing of registry hives (credential harvesting, remote persistence) for authenticated admins.',
    'RemoteRegistry Disabled', 'Disabled on Windows 10/11 clients', 'Medium', 'Breaks some inventory and vulnerability scanners that read the registry remotely.', E,
    targets=[svc('RemoteRegistry', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Disabled')], toggle='Remote Registry off',
    basis='INFERENCE: RemoteRegistry default start type on client SKUs')
chk('RA-QUICKASSIST', 'RA', 'Quick Assist removed (if not used)', 'Medium', ['T1219.002', 'T1566.004'],
    'Storm-1811 (Black Basta) vishing campaigns talked users into opening Quick Assist sessions. Microsoft recommends blocking or uninstalling remote assistance tools that are not in use.',
    'Quick Assist app not installed (Store app and the Windows 10 capability)', 'Installed (Store app; on Windows 10 also the App.Support.QuickAssist capability)', 'Medium',
    'Not reversible from Palisade; reinstall from the Microsoft Store if needed. Removes the app for all users and the provisioned copy. On Windows 10 it also removes the Quick Assist capability, which Optional features can add back.', S,
    targets=[appx('MicrosoftCorporationII.QuickAssist'), feat('App.Support.QuickAssist~~~~')], toggle='Quick Assist removed', admin=True,
    basis='VERIFIED: Microsoft Threat Intelligence, Storm-1811 Quick Assist abuse (May 2024); INFERENCE: capability App.Support.QuickAssist~~~~0.0.1.0, installed on Windows 10 22H2 (seen on the test PC)', refs=[R_QA])
chk('RA-RMM', 'RA', 'Remote access / RMM / tunneling tools present (review)', 'Medium', ['T1219', 'T1572'],
    'Legitimate RMM tools (AnyDesk, ScreenConnect, TeamViewer, Atera, NetSupport...) and tunnels (ngrok, cloudflared) are favorite persistence and C2 channels because they are signed and allow-listed.',
    'Only sanctioned remote access tools', 'None', 'None', 'Read-only. Matches are listed on the Running & Persistence tab.', N,
    eval_='Test-PlInventoryFinding', stage='Post', basis='INFERENCE: name/publisher/path signatures in the rules data block', refs=['https://attack.mitre.org/techniques/T1219/'])

# =========================================================== CRED
chk('CRED-LSAPPL', 'CRED', 'LSA protection (LSASS as a protected process)', 'High', ['T1003.001'],
    'Running LSASS as PPL blocks non-protected processes (Mimikatz, procdump, most credential dumpers) from opening LSASS memory and loading unsigned plug-ins.',
    'RunAsPPL = 1 (UEFI lock) or 2 (no lock, Windows 11 22H2 and later); 1 on Windows 10', 'On for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity; otherwise off', 'Medium',
    'Third-party LSA plug-ins/drivers that do not meet Microsoft signing requirements fail to load (some smart-card and SSO agents). Restart required. Turning it off (RunAsPPL = 0) has no effect while the UEFI lock (value 1) is in place; that needs Microsoft\'s LSA protected process opt-out tool.', E,
    targets=[reg(HK_LSA, 'RunAsPPL', 2, eff=None, cmp='in', ok=[1, 2], absentStatus='Warn', noDefault=True, off=0,
                 recRules=[{'maxBuild': 22620, 'rec': 1, 'ok': [1],
                            'why': 'On this release only 1 turns LSA protection on: 2 (without the UEFI lock) is enforced from Windows 11 22H2 on.'}])],
    toggle='LSA protection on', reboot=True, runtimeFn='Get-PlLsaPplRuntime', runtimeDefault=True,
    basis='VERIFIED: Configure added LSA protection (RunAsPPL 1 with UEFI lock, 2 without, which is enforced only on Windows 11 22H2 and later; on by default for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity); Policy CSP LocalSecurityAuthority (the policy writes to another key, so a PC it protects can have no RunAsPPL here); the event 12 of Wininit that says LSASS started as a protected process', refs=[R_LSA, R_LSACSP])
chk('CRED-WDIGEST', 'CRED', 'WDigest cleartext credential caching disabled', 'Critical', ['T1003.001', 'T1112'],
    'UseLogonCredential = 1 makes LSASS keep cleartext passwords for WDigest. Attackers set it, then wait for the next logon to harvest cleartext.',
    'UseLogonCredential absent or 0', 'Absent (off since Windows 8.1)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 0, eff=0)],
    toggle='WDigest cleartext caching off', basis='INFERENCE: WDigest UseLogonCredential (KB2871997 behavior)')
chk('CRED-LMHASH', 'CRED', 'LM hashes are not stored', 'High', ['T1003.002'],
    'LM hashes are trivially crackable.',
    'NoLMHash = 1', 'On (1)', 'Low', 'Takes effect at the next password change.', E,
    targets=[reg(HK_LSA, 'NoLMHash', 1, eff=1)], basis='INFERENCE: CIS "Do not store LAN Manager hash value"')
chk('CRED-BLANKPW', 'CRED', 'Accounts with blank passwords limited to console logon', 'High', ['T1078.003'],
    'Without this, a local account with an empty password can be used over the network.',
    'LimitBlankPasswordUse = 1', 'On (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'LimitBlankPasswordUse', 1, eff=1)], basis='INFERENCE: CIS "Accounts: Limit local account use of blank passwords"')
chk('CRED-CACHED', 'CRED', 'Cached domain logons limited', 'Medium', ['T1003.005'],
    'Each cached domain logon is an offline-crackable verifier (DCC2). Fewer cached entries mean fewer harvestable credentials on stolen or compromised laptops.',
    'CachedLogonsCount <= 4 (ACSC: 1)', '10', 'Medium', 'Users beyond the cache limit cannot log on while off-network.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'CachedLogonsCount', '4', type='String', eff=10, cmp='le')],
    applies=DOMAIN, basis='INFERENCE: CIS (<=4); ACSC recommends 1', refs=[R_ACSC])
chk('CRED-CREDSSP', 'CRED', 'CredSSP encryption oracle remediation: force updated clients', 'Medium', ['T1557'],
    'Blocks CredSSP sessions with unpatched peers (CVE-2018-0886), which could otherwise be abused to execute code on the target.',
    'AllowEncryptionOracle = 0', 'Mitigated (1)', 'Low', 'RDP to unpatched hosts fails.', E,
    targets=[reg(HK_POL_SYS + r'\CredSSP\Parameters', 'AllowEncryptionOracle', 0, eff=1)],
    basis='INFERENCE: CredSSP Encryption Oracle Remediation policy')
chk('CRED-AUTOLOGON', 'CRED', 'No automatic logon with a stored cleartext password', 'Critical', ['T1552.002'],
    'AutoAdminLogon with a DefaultPassword value stores the account password in cleartext in HKLM, where any admin-level tool can read it.',
    'DefaultPassword absent; AutoAdminLogon = 0', 'Absent', 'Medium',
    'The machine will stop logging on automatically. The stored password is never written to the change journal and cannot be restored.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'DefaultPassword', None, type='String', cmp='absent', sensitive=True),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'AutoAdminLogon', '0', type='String', eff='0', cmp='in', ok=['0'])],
    basis='INFERENCE: Winlogon AutoAdminLogon/DefaultPassword')
chk('CRED-LAPS', 'CRED', 'Windows LAPS manages a local administrator password', 'Medium', ['T1550.002', 'T1078.003'],
    'Without LAPS, local admin passwords are often identical across a fleet, so one dumped hash gives pass-the-hash access everywhere.',
    'The policy in force backs the password up to Microsoft Entra ID or Active Directory, as this device is joined (or legacy LAPS manages it)', 'Not configured', 'None', 'Read-only. Configure through Intune or Group Policy.', N,
    eval_='Test-PlLaps', applies=JOINED, basis='VERIFIED: Windows LAPS policy settings (the four policy roots, the first that holds a value in force; BackupDirectory 0 or absent is Disabled) and the Windows LAPS overview (backup by join state)', refs=[R_LAPS, R_LAPS_POLICY])
chk('CRED-URA', 'CRED', 'Sensitive privileges held only by expected principals', 'High', ['T1134', 'T1068', 'T1003'],
    'Extra holders of SeDebug, SeImpersonate, SeLoadDriver, SeBackup/Restore, SeTakeOwnership, SeTcb or SeCreateToken can escalate to SYSTEM or read any file. Unexpected grants are a persistence trick.',
    'Only Windows default holders', 'Administrators and built-in service SIDs', 'None', 'Read-only. Review with secpol.msc > User Rights Assignment.', N,
    eval_='Test-PlUserRights', admin=True, basis='INFERENCE: secedit export [Privilege Rights]; expected holders are Windows defaults')
chk('CRED-DENYNET', 'CRED', 'Local accounts denied network logon (domain-joined)', 'High', ['T1550.002', 'T1021.002'],
    'Denying network logon to the "Local account" SID (S-1-5-113) stops local-admin pass-the-hash lateral movement across a domain.',
    'SeDenyNetworkLogonRight includes *S-1-5-113', 'Not configured', 'High', 'Read-only. Breaks remote management with local accounts; configure through Group Policy.', N,
    eval_='Test-PlDenyNetworkLocal', admin=True, applies=DOMAIN, basis='INFERENCE: CIS/MS baseline for member workstations')

# =========================================================== ACCT
chk('ACCT-ADMIN500', 'ACCT', 'Built-in Administrator account disabled', 'High', ['T1078.003', 'T1110'],
    'The RID-500 account is a well-known target, exempt from Admin Approval Mode by default, and historically exempt from lockout.',
    'Disabled', 'Disabled', 'Medium', 'Make sure another administrator account exists before disabling.', E,
    targets=[lu(500, False)], basis='INFERENCE: well-known RID 500')
chk('ACCT-GUEST', 'ACCT', 'Guest account disabled', 'High', ['T1078.001'],
    'An enabled Guest account allows unauthenticated-equivalent access.',
    'Disabled', 'Disabled', 'Low', 'No expected breakage.', E, targets=[lu(501, False)], toggle='Guest account off',
    basis='INFERENCE: well-known RID 501')
chk('ACCT-PWREQ', 'ACCT', 'Enabled local accounts require a password', 'High', ['T1078.003'],
    'An account flagged "password not required" may be given an empty password whatever the password policy says, and an account with an empty password can be signed in to by anyone at the PC.',
    'Password required on every enabled local account', 'Required, as net user creates accounts; some accounts are made without it',
    'Low', 'Sets the flag only: each account keeps the password it has, an empty one included, until it is changed. Give an account without a password one first. Together with a minimum password length (ACCT-MINLEN), an empty password can then no longer be set.', E,
    targetsFn='Get-PlPwReqTargets', dynAllow=[{'kind': 'LocalUser', 'prop': 'PasswordRequired'}],
    basis='VERIFIED: net user reference (/passwordreq: whether an account must have a password; the default is yes); INFERENCE: Win32_UserAccount PasswordRequired is that flag; clearing it does not change the current password, as Microsoft describes for the flag in Active Directory, where it overrides the password policy when a password is set', refs=[R_NETUSER])
chk('ACCT-ADMINS', 'ACCT', 'Local Administrators group membership (review)', 'Medium', ['T1098', 'T1136.001'],
    'Every extra member of Administrators is another credential that yields full control. Unknown or orphaned SIDs are a persistence red flag.',
    'Built-in Administrator plus named admins only', 'Administrator and the first user', 'None', 'Read-only.', N,
    eval_='Test-PlAdminGroup', basis='INFERENCE: ADSI WinNT group enumeration of S-1-5-32-544')
chk('ACCT-MINLEN', 'ACCT', 'Minimum password length 14', 'Medium', ['T1110'],
    'Short passwords fall to online guessing and offline cracking.',
    'MinimumPasswordLength >= 14', '0', 'Low', 'Applies at the next password change. Domain accounts use the domain policy instead.', E,
    targets=[sp('MinimumPasswordLength', 14, cmp='ge', def_=0)], admin=True, basis='INFERENCE: CIS password policy')
chk('ACCT-COMPLEX', 'ACCT', 'Password complexity required', 'Low', ['T1110'],
    'Complexity rules block the most common dictionary passwords.',
    'PasswordComplexity = 1', '0 on standalone machines', 'Low', 'Applies at the next password change.', E,
    targets=[sp('PasswordComplexity', 1, def_=0)], admin=True, basis='INFERENCE: CIS password policy')
chk('ACCT-LOCKOUT', 'ACCT', 'Account lockout after 10 or fewer failed attempts', 'Medium', ['T1110.001', 'T1110.003'],
    'Without lockout, RDP/SMB password guessing against local accounts is unlimited.',
    'LockoutBadCount 1-10; LockoutDuration >= 15; ResetLockoutCount >= 15', '10 attempts / 10 minutes on new Windows 11 installs', 'Low', 'Locked-out users wait out the duration.', E,
    targets=[sp('LockoutBadCount', 10, cmp='range', ok=[1, 10], def_=10), sp('LockoutDuration', 15, cmp='ge', def_=10),
             sp('ResetLockoutCount', 15, cmp='ge', def_=10)], admin=True,
    basis='VERIFIED: Account lockout policy (Windows 11: 10 failed sign-ins by default, locked out for 10 minutes, counter reset after 10 minutes)', refs=[R_LOCKOUT])
chk('ACCT-INACTIVITY', 'ACCT', 'Screen locks after 15 minutes of inactivity', 'Low', ['T1078'],
    'An unlocked, unattended session gives anyone at the keyboard the user\'s full access.',
    'InactivityTimeoutSecs 1-900', 'Not configured', 'Low', 'The session locks after idle time.', E,
    targets=[reg(HK_POL_SYS, 'InactivityTimeoutSecs', 900, eff=0, cmp='range', ok=[1, 900])], basis='INFERENCE: CIS "Interactive logon: Machine inactivity limit"')
chk('ACCT-LASTUSER', 'ACCT', 'Last signed-in user name hidden', 'Low', ['T1087.001'],
    'Showing the last user name hands half of a credential to anyone at the logon screen.',
    'DontDisplayLastUserName = 1', 'Shown (0)', 'Low', 'Users must type their user name.', S,
    targets=[reg(HK_POL_SYS, 'DontDisplayLastUserName', 1, eff=0)], basis='INFERENCE: CIS "Interactive logon: Don\'t display last signed-in"')

# =========================================================== PRIV
chk('PRIV-UAC', 'PRIV', 'User Account Control enabled', 'Critical', ['T1548.002'],
    'With UAC off, every admin process runs with a full token and any code an admin launches gets full system control silently.',
    'EnableLUA = 1', 'On (1)', 'Low', 'Restart required.', E,
    targets=[reg(HK_POL_SYS, 'EnableLUA', 1, def_=1, eff=1)], toggle='UAC on', reboot=True,
    basis='VERIFIED: MS-GPSB EnableLUA', refs=[R_GPSB])
chk('PRIV-UACADMIN', 'PRIV', 'UAC prompts administrators on the secure desktop', 'Medium', ['T1548.002'],
    'The default (5) auto-elevates Windows binaries, which is what most UAC bypasses exploit. Prompting for consent or credentials on every elevation closes that class.',
    'ConsentPromptBehaviorAdmin = 2 (consent on secure desktop) or 1 (credentials)', '5 (consent for non-Windows binaries)', 'Low', 'More elevation prompts for admins.', E,
    targets=[reg(HK_POL_SYS, 'ConsentPromptBehaviorAdmin', 2, def_=5, eff=5, cmp='in', ok=[1, 2])],
    basis='VERIFIED: UAC elevation prompt behavior policy', refs=[R_UACPROMPT])
chk('PRIV-UACUSER', 'PRIV', 'UAC automatically denies elevation for standard users', 'Medium', ['T1548.002', 'T1056.002'],
    'Credential prompts in a standard user session can be spoofed to phish admin credentials. Denying elevation forces admins to use a separate session.',
    'ConsentPromptBehaviorUser = 0', '3 (prompt for credentials)', 'Medium', 'Standard users can no longer elevate over the shoulder.', S,
    targets=[reg(HK_POL_SYS, 'ConsentPromptBehaviorUser', 0, def_=3, eff=3)], basis='INFERENCE: Microsoft security baseline value')
chk('PRIV-UACSECURE', 'PRIV', 'UAC uses the secure desktop', 'Medium', ['T1548.002'],
    'The secure desktop prevents other processes from driving or spoofing the elevation prompt.',
    'PromptOnSecureDesktop = 1', 'On (1)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_POL_SYS, 'PromptOnSecureDesktop', 1, def_=1, eff=1)], basis='INFERENCE: CIS UAC settings')
chk('PRIV-UACBUILTIN', 'PRIV', 'Admin Approval Mode for the built-in Administrator', 'Medium', ['T1548.002'],
    'Without it, the RID-500 account runs everything fully elevated with no prompt.',
    'FilterAdministratorToken = 1', '0', 'Low', 'The built-in Administrator gets UAC prompts.', E,
    targets=[reg(HK_POL_SYS, 'FilterAdministratorToken', 1, eff=0)], basis='INFERENCE: STIG V-253468 registry value')
chk('PRIV-LATFP', 'PRIV', 'Remote UAC token filtering applies to local accounts', 'High', ['T1550.002', 'T1021.002'],
    'LocalAccountTokenFilterPolicy = 1 gives local admin accounts a full token over the network, so pass-the-hash with any local admin works against admin shares, WMI and services. Attackers set it to enable lateral movement.',
    'LocalAccountTokenFilterPolicy absent or 0', 'Absent (filtered)', 'Medium', 'Remote admin with local accounts (not domain accounts) loses elevation.', E,
    targets=[reg(HK_POL_SYS, 'LocalAccountTokenFilterPolicy', 0, eff=0)], toggle='Remote UAC filtering for local accounts',
    basis='INFERENCE: MS Security Guide "Apply UAC restrictions to local accounts on network logons"')
chk('PRIV-ADMINPROT', 'PRIV', 'Administrator protection (Windows 11)', 'Medium', ['T1548.002'],
    'Administrator protection replaces split-token UAC with a separate isolated admin account and Windows Hello authorization for every elevation, which eliminates token-sharing UAC bypasses. It reached general availability in 2026 and is part of the 24H2-26H2 baselines.',
    'TypeOfAdminApprovalMode = 2', 'Legacy Admin Approval Mode', 'Medium',
    'Every elevation needs Windows Hello or credential authorization, and a program run as administrator runs as a separate account with its own profile, without the user\'s settings and sign-ins. Microsoft does not recommend it for devices managed with Windows LAPS, Cloud PCs, Azure Virtual Desktop session hosts or devices that depend on Hyper-V; test app compatibility first. On a PC people reach over Remote Desktop, install the updates of October 28, 2026 first: before them, users who are no administrators were refused (0xC000000D). Restart required.', S,
    targets=[reg(HK_POL_SYS, 'TypeOfAdminApprovalMode', 2, eff=1)], reboot=True,
    applies={'minBuild': 26100, 'minUpdate': {'date': '2026-08-27', 'builds': [{'build': 26100, 'ubr': 9278, 'kb': 'KB5120998'}, {'build': 26200, 'ubr': 9278, 'kb': 'KB5120998'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 3086, 'kb': 'KB5124006'}]},
             'why': 'Administrator protection came to Windows 11 24H2 and 25H2 with the update of August 27, 2026, and to 26H1 with that of September 22, 2026; before it, Windows does not read the value.'},
    basis='VERIFIED: Policy CSP LocalPoliciesSecurityOptions UserAccountControl_TypeOfAdminApprovalMode (1 default legacy, 2 Administrator protection); Windows 11 26H2 security baseline; Administrator protection (Microsoft Learn): available with KB5120998 (26100.9278 and 26200.9278, August 27, 2026), off by default, and on 26H1 with KB5124006 (28000.3086, September 22, 2026), whose page also names the Remote Desktop problem and KB5127653 that ends it, on Home, Pro, Enterprise and Education; INFERENCE: registry value name from the 24H2 baseline GPO as quoted on the baseline post', refs=[R_BASE26, R_ADMINPROT, R_LSPCSP, R_ADMINPROTBLOG])
chk('PRIV-AIE', 'PRIV', 'AlwaysInstallElevated disabled', 'Critical', ['T1548'],
    'With both HKLM and HKCU AlwaysInstallElevated = 1, any user can install an MSI as SYSTEM. It is a one-step privilege escalation.',
    'AlwaysInstallElevated absent or 0 (HKLM and HKCU)', 'Absent', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, eff=0),
             reg(r'HKCU\Software\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, eff=0)],
    basis='INFERENCE: Windows Installer policy')
chk('PRIV-MSIUSER', 'PRIV', 'Users cannot change Windows Installer options', 'Low', ['T1548'],
    'Stops users from overriding installer security options normally reserved for admins.',
    'EnableUserControl = 0', '0', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'EnableUserControl', 0, eff=0)], basis='INFERENCE: CIS Windows Installer')
chk('PRIV-UNQUOTED', 'PRIV', 'No exploitable unquoted service paths', 'High', ['T1574.009'],
    'An unquoted service path containing spaces lets anyone who can write to an intermediate folder plant an executable that runs as the service account (often SYSTEM).',
    'All service image paths with spaces are quoted', 'Windows services are quoted; third-party installers sometimes are not', 'None',
    'Read-only. Quote the ImagePath in the service registry key.', N, eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: path-interception analysis in the inventory engine')
chk('PRIV-SVCACL', 'PRIV', 'Service executables not writable by standard users', 'Critical', ['T1574.010'],
    'If a standard user can modify a service binary (or its DLL), they can replace it and run code as the service account at the next start.',
    'No service binary, and no DLL the service host runs for a service, grants write to Users/Authenticated Users/Everyone', 'Windows binaries are TrustedInstaller-owned', 'None',
    'Read-only. Fix the file ACL or reinstall the vendor software.', N, eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='INFERENCE: NTFS ACL inspection in the inventory engine')
chk('PRIV-PATHACL', 'PRIV', 'System PATH directories not writable by standard users', 'High', ['T1574.007', 'T1574.001'],
    'A user-writable directory in the machine PATH lets an attacker plant DLLs or executables that privileged processes load by name. An entry whose folder does not exist is as good when standard users can create it, as they can under C:\\.',
    'No machine PATH entry is writable by Users/Authenticated Users/Everyone, or missing where they can create it', 'Default PATH entries are protected', 'None',
    'Read-only. Remove the entry or fix the folder ACL.', N, eval_='Test-PlPathAcl', basis='INFERENCE: NTFS ACL inspection')
chk('PRIV-TASKACL', 'PRIV', 'Privileged scheduled tasks do not run user-writable files', 'High', ['T1053.005', 'T1574.010'],
    'A SYSTEM or highest-privilege task whose executable or script lives in a user-writable path is a privilege escalation waiting to happen.',
    'Privileged tasks execute files only from protected locations', 'Windows tasks run protected binaries', 'None',
    'Read-only. Fix the task or the file ACL.', N, eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='INFERENCE: scheduled task principal and NTFS ACL inspection')
chk('PRIV-DEVMODE', 'PRIV', 'Developer mode / unsigned app sideloading off', 'Low', ['T1553'],
    'Developer mode allows installing unsigned app packages and loosens several platform protections.',
    'AllowDevelopmentWithoutDevLicense = 0', 'Off', 'Low', 'Breaks local app development workflows.', S,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock', 'AllowDevelopmentWithoutDevLicense', 0, eff=0)],
    basis='INFERENCE: AppModelUnlock registry value')

# =========================================================== EXEC
chk('EXEC-PSV2', 'EXEC', 'PowerShell 2.0 engine removed', 'High', ['T1689', 'T1059.001'],
    'powershell -Version 2 downgrades to an engine with no AMSI, no script block logging and no Constrained Language Mode, which is a well-known logging and AV bypass. Microsoft removed it from 24H2+ in August 2025.',
    'MicrosoftWindowsPowerShellV2Root disabled or absent', 'Removed on 24H2+; optional feature on older builds', 'Low', 'Only breaks software that hard-requires PowerShell 2.0.', E,
    targets=[feat('MicrosoftWindowsPowerShellV2Root'), feat('MicrosoftWindowsPowerShellV2')], toggle='PowerShell 2.0 off', admin=True, reboot=True,
    basis='VERIFIED: KB5065506 PowerShell 2.0 removal', refs=[R_PS2])
chk('EXEC-WSH', 'EXEC', 'Windows Script Host disabled', 'High', ['T1059.005', 'T1059.007', 'T1204.002'],
    'wscript/cscript execute .vbs/.js/.wsf payloads from phishing archives and are a staple of initial-access loaders.',
    'Enabled = 0', 'Enabled', 'Medium', 'Breaks legacy .vbs logon scripts and some installers.', S,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings', 'Enabled', 0, eff=1),
             reg(r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings', 'Enabled', 0, eff=1)], toggle='Windows Script Host off',
    basis='INFERENCE: WSH Settings Enabled value; the 32-bit script host in SysWOW64 reads the same key under WOW6432Node, which Windows keeps apart (1.34.0)')
chk('EXEC-SCRIPTASSOC', 'EXEC', 'Script file types open in Notepad when double-clicked', 'Medium', ['T1204.002', 'T1059.005', 'T1218.005'],
    'Phishing payloads (.js, .jse, .vbs, .vbe, .wsf, .wsh, .hta) depend on the user double-clicking them. Associating them with Notepad turns execution into display.',
    'Shell\\Open\\Command for JSFile, JSEFile, VBSFile, VBEFile, WSFFile, WSHFile, htafile = notepad', 'wscript.exe / mshta.exe', 'Medium',
    'Users can no longer launch these script types by double-click. Explicit "wscript file.vbs" still works.', S,
    targets=[reg(r'HKLM\SOFTWARE\Classes\%s\Shell\Open\Command' % cls, '', '"%SystemRoot%\\System32\\notepad.exe" "%1"',
                 type='ExpandString', eff=None, absentStatus='Fail', cmp='eqns')
             for cls in ('JSFile', 'JSEFile', 'VBSFile', 'VBEFile', 'WSFFile', 'WSHFile', 'htafile')],
    basis='INFERENCE: common hardening practice; original commands are journaled for exact rollback')
chk('EXEC-SMARTSCREEN', 'EXEC', 'SmartScreen for apps and files enabled', 'High', ['T1204.002', 'T1553.005'],
    'SmartScreen checks downloaded executables against reputation and Mark-of-the-Web, warning on unknown or malicious files.',
    'EnableSmartScreen = 1, or no policy and "Check apps and files" on in Windows Security', 'On (warn) when not configured', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableSmartScreen', 1, eff=1, unsetFn='Get-PlSmartScreenLocal')],
    basis='VERIFIED: EnableSmartScreen, and that users decide while the policy is not configured (Policy CSP SmartScreen, available SmartScreen settings); INFERENCE: the switch "Check apps and files" of Windows Security is SmartScreenEnabled under SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer, and Off there is off', refs=[R_SMARTSCREENCSP, R_SMARTSCREENSET])
chk('EXEC-SMARTSCREENBLOCK', 'EXEC', 'SmartScreen warnings cannot be bypassed', 'Medium', ['T1204.002'],
    'In Warn mode users click "Run anyway"; Block mode removes the bypass for unknown or malicious files.',
    'ShellSmartScreenLevel = Block', 'Warn', 'Medium', 'Users cannot run unrecognized downloaded apps without admin help.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'ShellSmartScreenLevel', 'Block', type='String', eff='Warn')], applies={'minBuild': 15063},
    basis='INFERENCE: Windows Defender SmartScreen policy (ShellSmartScreenLevel, Windows 10 1703 and later)')
chk('EXEC-EDGESS', 'EXEC', 'Microsoft Edge SmartScreen enforced', 'Medium', ['T1189', 'T1566.002'],
    'Edge SmartScreen blocks phishing and malware sites and downloads; preventing override stops users clicking through warnings.',
    'Edge SmartScreenEnabled = 1, PreventSmartScreenPromptOverride = 1', 'On, override allowed', 'Low', 'Users cannot bypass SmartScreen warnings in Edge.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'SmartScreenEnabled', 1, eff=1),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'PreventSmartScreenPromptOverride', 1, eff=0)],
    applies={'managed': True, 'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT, 'why': 'Microsoft Edge ignores these two policies elsewhere; EXEC-SMARTSCREEN and EXEC-SMARTSCREENBLOCK cover SmartScreen in Windows itself.'},
    basis='VERIFIED: Microsoft Edge policy reference (SmartScreenEnabled and PreventSmartScreenPromptOverride are available only on Windows joined to Active Directory or Microsoft Entra ID, or enrolled for device management)',
    refs=['https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies#smartscreenenabled'])
chk('EXEC-MOTW', 'EXEC', 'Downloaded files keep Mark-of-the-Web zone information', 'High', ['T1553.005'],
    'SaveZoneInformation = 1 stops Windows tagging downloads with Mark-of-the-Web, which silently disables SmartScreen, Office Protected View and macro blocking for those files.',
    'SaveZoneInformation absent or 2 (HKCU and HKLM)', 'Preserve (absent)', 'Low', 'No expected breakage.', E,
    targets=[reg(r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', None, eff=2, cmp='in', ok=[2]),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments', 'SaveZoneInformation', None, eff=2, cmp='in', ok=[2])],
    basis='INFERENCE: Attachment Manager policy (1 do not preserve, 2 preserve)')
chk('EXEC-AUTORUN', 'EXEC', 'AutoRun and AutoPlay disabled', 'Medium', ['T1091'],
    'AutoRun/AutoPlay executes or offers content from inserted media and network locations, which spreads USB-borne malware.',
    'NoDriveTypeAutoRun = 255, NoAutorun = 1, NoAutoplayfornonVolume = 1', 'NoDriveTypeAutoRun 0x91', 'Low', 'Media no longer prompts with actions on insert.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun', 255, eff=145),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun', 1, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoAutoplayfornonVolume', 1, eff=0)],
    toggle='AutoRun / AutoPlay off', basis='INFERENCE: CIS AutoPlay policies')
OFFICE_APPS = ('word', 'excel', 'powerpoint')
# The apps whose key of the internet macro policy a source gives (1.27.0); Project and Publisher have the policy too.
OFFICE_MACRO_APPS = OFFICE_APPS + ('access', 'visio')
R_STIG365 = 'https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/'
# Test-PlOfficeInstalled finds Microsoft 365 Apps (Click-to-Run) and the MSI Office of version 16.0.
NO_OFFICE = 'Microsoft Office (Microsoft 365 Apps, or Office 2016 or later) is not installed on this PC.'
NO_RECALL = 'Recall is not on this PC (Windows offers it on Copilot+ PCs only), so there is nothing to switch off.'
chk('EXEC-OFFICEMACRO', 'EXEC', 'Office blocks macros in files from the internet', 'High', ['T1566.001', 'T1204.002'],
    'VBA macros in downloaded documents are a long-running initial-access vector. Current Microsoft 365 Apps block them by default, and the explicit policy makes that independent of channel and version.',
    'blockcontentexecutionfrominternet = 1 for Word, Excel, PowerPoint, Access and Visio', 'Blocked by default in current Microsoft 365 Apps; policy not set', 'Low',
    'Users cannot enable macros in internet-sourced files. Trusted locations or unblocking the file still work.', E,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, 'blockcontentexecutionfrominternet', 1, eff=None, absentStatus='Warn')
             for app in OFFICE_MACRO_APPS],
    applies={'requiresFn': 'Test-PlOfficeInstalled', 'requiresText': NO_OFFICE},
    basis='VERIFIED: Office internet macro blocking (a policy for each of seven apps); the key and value of Word, Excel, PowerPoint, Access and Visio per the DISA STIGs for Word 2016 and Microsoft 365 Apps (V-71107, V-223336, V-223383, V-223280, V-223399). Project and Publisher are left out: no source gives their key',
    refs=[R_MACRO, R_STIG365 + 'V-223280', R_STIG365 + 'V-223399'])
chk('EXEC-OFFICEVBA', 'EXEC', 'Office VBA macros disabled except digitally signed', 'Medium', ['T1566.001', 'T1204.002'],
    'Restricting VBA to signed macros removes the user\'s ability to enable arbitrary macro code.',
    'VBAWarnings = 3 (signed only) or 4 (all disabled)', '2 (disable with notification)', 'High', 'Breaks unsigned business macros.', S,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, 'VBAWarnings', 3, eff=2, cmp='in', ok=[3, 4])
             for app in OFFICE_APPS],
    applies={'requiresFn': 'Test-PlOfficeInstalled', 'requiresText': NO_OFFICE}, basis='INFERENCE: Office Trust Center VBA policy values')

# =========================================================== LOG
HK_PSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
chk('LOG-SBL', 'LOG', 'PowerShell script block logging on', 'High', ['T1059.001', 'T1027'],
    'Script block logging (event 4104) records deobfuscated PowerShell as it executes. It is the primary source for PowerShell detections.',
    'EnableScriptBlockLogging = 1', 'Off (only suspicious blocks are auto-logged)', 'Low', 'Increases PowerShell Operational log volume.', E,
    targets=[reg(HK_PSPOL + r'\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, eff=0)], toggle='PowerShell script block logging on',
    basis='INFERENCE: PowerShell Group Policy ScriptBlockLogging')
chk('LOG-PSMODULE', 'LOG', 'PowerShell module logging on', 'Low', ['T1059.001'],
    'Module logging (event 4103) records pipeline execution details, including parameter values.',
    'EnableModuleLogging = 1 with ModuleNames *', 'Off', 'Low', 'Noticeable log volume on admin workstations.', S,
    targets=[reg(HK_PSPOL + r'\ModuleLogging', 'EnableModuleLogging', 1, eff=0),
             reg(HK_PSPOL + r'\ModuleLogging\ModuleNames', '*', '*', type='String', eff=None, absentStatus='Fail')],
    basis='INFERENCE: PowerShell Group Policy ModuleLogging')
chk('LOG-CMDLINE', 'LOG', 'Process command lines included in event 4688', 'High', ['T1059', 'T1218'],
    'Without command lines, process-creation auditing shows only image names, which is useless for detecting LOLBin abuse.',
    'ProcessCreationIncludeCmdLine_Enabled = 1', '0', 'Low', 'Command lines can contain secrets; restrict Security log access.', E,
    targets=[reg(HK_POL_SYS + r'\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 1, eff=0)], toggle='Process command-line auditing on',
    basis='INFERENCE: "Include command line in process creation events" policy', refs=[R_AUDPROC])
chk('LOG-SCENOLEGACY', 'LOG', 'Advanced audit policy overrides legacy categories', 'Low', ['T1685.001'],
    'If this is turned off, legacy category-level audit settings can silently override the subcategory settings below, which an attacker or a stale GPO can use to switch auditing off.',
    'SCENoApplyLegacyAuditPolicy = 1 (or not set)', 'Enabled (effective default on client computers)', 'Low', 'No expected breakage.', E,
    targets=[reg(HK_LSA, 'SCENoApplyLegacyAuditPolicy', 1, eff=1)],
    refs=['https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override'],
    basis='VERIFIED: Microsoft Learn security policy reference (effective default Enabled on client computers)')

G = '-69AE-11D9-BED3-505054503030}'
AUD_GROUPS = [
    ('LOG-AUD-ACCTLOGON', 'Audit: credential validation', ['T1110', 'T1078'],
     'Credential validation events (4776) show password spraying and NTLM authentication against local accounts.',
     [('{0CCE923F' + G, 'Credential Validation', 3)]),
    ('LOG-AUD-ACCTMGMT', 'Audit: account and group management', ['T1136.001', 'T1098'],
     'Account and group change events (4720, 4732...) catch backdoor accounts and privilege grants.',
     [('{0CCE9237' + G, 'Security Group Management', 1), ('{0CCE9235' + G, 'User Account Management', 3)]),
    ('LOG-AUD-TRACKING', 'Audit: process creation and PnP', ['T1059', 'T1200'],
     'Process creation (4688) is the backbone of endpoint detection when no EDR or Sysmon is present. PnP events record device insertion.',
     [('{0CCE922B' + G, 'Process Creation', 1), ('{0CCE9248' + G, 'Plug and Play Events', 1)]),
    ('LOG-AUD-LOGON', 'Audit: logon, logoff, lockout and special logons', ['T1078', 'T1110', 'T1021'],
     'Logon events (4624/4625/4672/4740) are required to trace lateral movement and brute force.',
     [('{0CCE9215' + G, 'Logon', 3), ('{0CCE9216' + G, 'Logoff', 1), ('{0CCE9217' + G, 'Account Lockout', 2),
      ('{0CCE921B' + G, 'Special Logon', 1), ('{0CCE921C' + G, 'Other Logon/Logoff Events', 3), ('{0CCE9249' + G, 'Group Membership', 1)]),
    ('LOG-AUD-OBJECT', 'Audit: removable storage, shares and other object access', ['T1052', 'T1039', 'T1053.005'],
     'Covers removable-media file access, share access and "Other Object Access" (scheduled task create/modify 4698-4702).',
     [('{0CCE9245' + G, 'Removable Storage', 3), ('{0CCE9227' + G, 'Other Object Access Events', 3),
      ('{0CCE9244' + G, 'Detailed File Share', 2), ('{0CCE9224' + G, 'File Share', 3)]),
    ('LOG-AUD-POLICY', 'Audit: audit, authentication and firewall policy changes', ['T1685.001', 'T1686.003'],
     'Policy change events catch attackers disabling auditing (4719), granting user rights (4704) or changing firewall rules (MPSSVC).',
     [('{0CCE922F' + G, 'Audit Policy Change', 1), ('{0CCE9230' + G, 'Authentication Policy Change', 1),
      ('{0CCE9231' + G, 'Authorization Policy Change', 1), ('{0CCE9232' + G, 'MPSSVC Rule-Level Policy Change', 3)]),
    ('LOG-AUD-PRIV', 'Audit: sensitive privilege use', ['T1134'],
     'Sensitive privilege use (4673/4674) surfaces SeDebug and SeTcb usage.',
     [('{0CCE9228' + G, 'Sensitive Privilege Use', 3)]),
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
        basis='VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS/MS baseline',
        refs=[R_AUDGUID, R_AUDCONST])

chk('LOG-SIZESEC', 'LOG', 'Security event log at least 192 MB', 'Medium', ['T1685.005'],
    'A 20 MB Security log rolls over in hours on a busy host, so the evidence is gone before anyone looks.',
    'Maximum size >= 196,608 KB', '20,480 KB', 'Low', 'Uses more disk.', E,
    targets=[evl('Security', 201326592)], admin=True, basis='INFERENCE: CIS event log size recommendations')
chk('LOG-SIZESYS', 'LOG', 'System and Application logs at least 32 MB', 'Low', ['T1685.005'],
    'Larger System/Application logs keep service-install (7045) and application-crash history long enough to investigate.',
    'Maximum size >= 32,768 KB', '20,480 KB', 'Low', 'Uses more disk.', E,
    targets=[evl('System', 33554432), evl('Application', 33554432)], admin=True, basis='INFERENCE: CIS event log size recommendations')
chk('LOG-SIZEPS', 'LOG', 'PowerShell Operational log at least 64 MB', 'Low', ['T1059.001', 'T1685.005'],
    'Script block logging fills the default 15 MB PowerShell log quickly.',
    'Maximum size >= 65,536 KB', '15,360 KB', 'Low', 'Uses more disk.', S,
    targets=[evl('Microsoft-Windows-PowerShell/Operational', 67108864)], admin=True, basis='INFERENCE: operational sizing guidance')
chk('LOG-SIZEWMI', 'LOG', 'WMI-Activity Operational log at least 16 MB', 'Low', ['T1546.003', 'T1685.005'],
    'Event 5861 of this log records each new permanent WMI event subscription, in any namespace: the trace a WMI backdoor leaves. At its default 1 MB the log held about one day on the Windows 11 test PC, so the event is gone before anyone looks.',
    'Maximum size >= 16,384 KB', '1,024 KB', 'Low', 'Uses more disk.', S,
    targets=[evl('Microsoft-Windows-WMI-Activity/Operational', 16777216)], admin=True,
    basis='INFERENCE: measured on the Windows 11 test PC (1 MB, 1,310 records, about one day); event 5861 per Microsoft WMI tracing; LOG-CHANNELS keeps the log on',
    refs=['https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity'])
chk('LOG-SYSMON', 'LOG', 'Sysmon telemetry present', 'Info', ['T1059', 'T1055'],
    'Sysmon adds process, network, image-load and registry telemetry that native auditing lacks. Palisade reports only whether it is present.',
    'Sysmon installed with a maintained config', 'Not installed', 'None', 'Informational. Windows 11 24H2 and later have Sysmon as an optional feature, off by default (Enable-WindowsOptionalFeature -Online -FeatureName Sysmon, then sysmon -i). Remove the download from Sysinternals first: the two do not run beside each other.', N, eval_='Test-PlSysmon', info=True,
    basis='INFERENCE: Sysmon service/driver names; VERIFIED: How to enable Sysmon (the optional feature, off by default, and that the standalone version has to go first)', refs=[R_SYSMONFEAT])

# =========================================================== PLAT
chk('PLAT-SECUREBOOT', 'PLAT', 'UEFI Secure Boot enabled', 'High', ['T1542.003', 'T1542.001'],
    'Secure Boot stops unsigned bootloaders and bootkits (BlackLotus-class) from loading before the OS and its defenses.',
    'Secure Boot on', 'On for Windows 11-certified hardware', 'None', 'Read-only. Enable in UEFI firmware settings.', N,
    vmNote='Secure Boot is a setting of the virtual machine on its host: UEFI firmware (Hyper-V generation 2, OVMF on QEMU and KVM) with Secure Boot on. A machine that boots through a BIOS cannot have it without being created again.',
    eval_='Test-PlSecureBoot', basis='INFERENCE: SecureBoot\\State UEFISecureBootEnabled value')
chk('PLAT-TPM', 'PLAT', 'TPM present and ready', 'Medium', ['T1542'],
    'The TPM anchors BitLocker, Credential Guard, Windows Hello and measured boot.',
    'TPM 2.0 enabled and activated', 'Required by Windows 11', 'None', 'Read-only (firmware).', N, eval_='Test-PlTpm', admin=True,
    vmNote='A virtual machine gets its TPM from its host: a virtual TPM switched on in the settings of the machine.',
    basis='INFERENCE: Win32_Tpm (root\\CIMV2\\Security\\MicrosoftTpm)')
chk('PLAT-VBS', 'PLAT', 'Virtualization-based security running', 'Medium', ['T1003.001', 'T1068'],
    'VBS hosts Credential Guard and memory integrity in a hypervisor-isolated environment the kernel cannot tamper with.',
    'VirtualizationBasedSecurityStatus = 2 (running)', 'Running on many new Windows 11 devices', 'None', 'Read-only; enabled by HVCI or Credential Guard below.', N,
    eval_='Test-PlVbs', basis='VERIFIED: Enable memory integrity (Win32_DeviceGuard fields)', refs=[R_HVCI], vmNote='VBS in a virtual machine depends on what its host gives it: UEFI firmware with Secure Boot, a virtual TPM, and virtualization-based security for guests (nested virtualization on some hosts). Check the settings of the virtual machine on its host.')
chk('PLAT-HVCI', 'PLAT', 'Memory integrity (HVCI) enabled', 'High', ['T1068', 'T1014', 'T1543.003'],
    'HVCI enforces kernel code integrity from the hypervisor, which blocks unsigned and many vulnerable drivers and kernel code injection.',
    'HypervisorEnforcedCodeIntegrity Enabled = 1 and running', 'On for many new Windows 11 installs on capable hardware', 'Medium',
    'Incompatible drivers fail to load (check Windows Security > Core isolation for the list). Restart required.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity', 'Enabled', 1, eff=0, noDefault=True, off=0),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity', 1, eff=0, noDefault=True)],
    toggle='Memory integrity (HVCI) on', reboot=True, runtimeFn='Get-PlHvciRuntime', runtimeDefault=True,
    basis='VERIFIED: Enable memory integrity (registry method); OEM enablement (a PC that comes with it on has Enabled = 1 and no EnableVirtualizationBasedSecurity) and the Windows IT Pro blog (updates turn it on from October 2026), so a PC where it runs passes when a value is only not set', refs=[R_HVCI, R_HVCIOEM, R_HVCIAUTO])
chk('PLAT-CG', 'PLAT', 'Credential Guard running', 'High', ['T1003.001', 'T1550.002', 'T1550.003'],
    'Credential Guard isolates NTLM hashes and Kerberos TGTs in VBS, so dumping LSASS no longer yields reusable domain credentials.',
    'LsaCfgFlags = 1 or 2 and running, or not set and running by default', 'On by default from Windows 11 22H2 on Enterprise/Education devices that meet the requirements (Microsoft\'s overview says domain-joined)', 'Medium',
    'Blocks NTLMv1, MS-CHAPv2 (PEAP), unconstrained delegation and saved domain credentials in some apps. Restart required.', S,
    targets=[reg(HK_LSA, 'LsaCfgFlags', 2, eff=None, cmp='in', ok=[1, 2], absentStatus='Warn', noDefault=True),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'EnableVirtualizationBasedSecurity', 1, eff=0, noDefault=True)],
    reboot=True, runtimeFn='Get-PlCredGuardRuntime', runtimeDefault=True, vmNote='VBS in a virtual machine depends on what its host gives it: UEFI firmware with Secure Boot, a virtual TPM, and virtualization-based security for guests (nested virtualization on some hosts). Check the settings of the virtual machine on its host.', applies={'families': ['Enterprise', 'Education', 'LTSC']},
    basis='VERIFIED: Configure Credential Guard (LsaCfgFlags 1 UEFI lock, 2 no lock; Enterprise/Education only; on by default from Windows 11 22H2 on devices that meet the requirements, without UEFI lock; explicitly configured values overwrite the default after a restart)', refs=[R_CG, R_CGCFG])
chk('PLAT-VDB', 'PLAT', 'Microsoft vulnerable driver blocklist enabled', 'High', ['T1068', 'T1014'],
    'Blocks known-vulnerable signed drivers that BYOVD attacks load to kill EDR or gain kernel code execution.',
    'VulnerableDriverBlocklistEnable = 1', 'On by default from Windows 11 22H2', 'Low', 'Rarely blocks an old hardware driver. Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\CI\Config', 'VulnerableDriverBlocklistEnable', 1, eff=1,
                 noDefault=True, off=0)],
    toggle='Vulnerable driver blocklist on', reboot=True,
    applies={'minBuild': 22621, 'why': 'On this release the blocklist is enforced only while memory integrity (HVCI) is on; see PLAT-HVCI.'},
    basis='VERIFIED: KB5020779 (on by default from 22H2); value name corroborated by Microsoft Q&A', refs=[R_VDB_KB, R_VDB])
chk('PLAT-SAC', 'PLAT', 'Smart App Control state', 'Info', ['T1204.002'],
    'Smart App Control is consumer application control: only known-good or signed apps run.',
    'On (1) where usable', 'Evaluation on clean installs', 'None', 'Informational. It is switched in Windows Security, App & browser control. With the updates from March 26, 2026 on, Windows 11 24H2 and 25H2 can turn it on again without a new installation.', N, eval_='Test-PlSmartAppControl', info=True,
    applies={'minBuild': 22621, 'why': 'Smart App Control is part of Windows 11 22H2 and later only; PLAT-APPCONTROL reports App Control for Business, which Windows 10 has.'},
    basis='VERIFIED: Smart App Control is available on Windows 11 22H2 and later; INFERENCE: CI\\Policy VerifiedAndReputablePolicyState (0 off, 1 on, 2 evaluation)',
    refs=['https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview', 'https://support.microsoft.com/help/5079391'])
chk('PLAT-BCD', 'PLAT', 'Boot configuration not weakened (signing, debug, recovery)', 'Critical', ['T1553.006', 'T1014', 'T1542', 'T1490'],
    'testsigning, nointegritychecks or debug in the boot configuration let unsigned kernel code (rootkits) load. recoveryenabled No and bootstatuspolicy IgnoreAllFailures are the bcdedit steps ransomware uses to stop Windows from repairing itself.',
    'testsigning/nointegritychecks/debug not set; recovery enabled; boot status policy not IgnoreAllFailures', 'Not set / recovery enabled', 'None',
    'Read-only. Fix with bcdedit /set {current} testsigning off (or nointegritychecks off), bcdedit /set {current} recoveryenabled yes, bcdedit /set {current} bootstatuspolicy displayallfailures.', N,
    eval_='Test-PlBcd', admin=True, basis='VERIFIED: ATT&CK T1490 lists bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures; INFERENCE: element names are not localized, Yes/No values are',
    refs=[R_T1490])
chk('PLAT-MITIGATIONS', 'PLAT', 'System-wide exploit mitigations not disabled', 'High', ['T1211', 'T1068'],
    'DEP, ASLR, SEHOP, CFG and heap validation turned off system-wide make memory-corruption exploits reliable again.',
    'No system mitigation set to OFF', 'NOTSET/ON', 'None', 'Read-only. Reset in Windows Security > App & browser control > Exploit protection.', N,
    eval_='Test-PlSystemMitigations', applies={'minBuild': 16299},
    basis='VERIFIED: Customize exploit protection (system-level mitigations and their PowerShell names; NOTSET means the default applies); INFERENCE: Get-ProcessMitigation -System needs exploit protection (Windows 10 1709 and later)', refs=[R_EXPLOITCUST, R_EXPLOIT])
chk('PLAT-SEHOP', 'PLAT', 'SEHOP enabled', 'Low', ['T1211'],
    'Structured Exception Handler Overwrite Protection breaks a classic exploitation technique.',
    'DisableExceptionChainValidation = 0', 'On', 'Low', 'Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', 0, eff=0)], reboot=True,
    basis='INFERENCE: MS Security Guide SEHOP setting')
chk('PLAT-APPCONTROL', 'PLAT', 'Application control (App Control for Business / AppLocker)', 'Info', ['T1204.002', 'T1218'],
    'Allowlisting is the strongest control against unknown executables, and the top Essential Eight strategy.',
    'An enforced App Control or AppLocker policy', 'None', 'None', 'Informational; design policies carefully before enforcing.', N,
    eval_='Test-PlAppControl', info=True, basis='INFERENCE: CiTool policy listing and AppLocker effective policy', refs=[R_ACSC])

# =========================================================== DATA
chk('DATA-BITLOCKER', 'DATA', 'OS drive encrypted with BitLocker / Device Encryption', 'High', ['T1005', 'T1003'],
    'An unencrypted disk gives anyone with physical access (lost or stolen laptop) all data, cached credentials and the offline SAM.',
    'Protection on, XTS-AES', 'Device encryption on for many new Windows 11 devices', 'None',
    'Read-only. Enable from Control Panel > BitLocker Drive Encryption and escrow the recovery key first.', N,
    eval_='Test-PlBitLocker', admin=True, basis='INFERENCE: Win32_EncryptableVolume ProtectionStatus/EncryptionMethod')
chk('DATA-DEVENC', 'DATA', 'Automatic device encryption not switched off', 'Low', ['T1005'],
    'PreventDeviceEncryption = 1 stops Windows from encrypting the drive of a device that qualifies for device encryption, which since Windows 11 24H2 includes more devices. Scripts that strip Windows down often set it; a lost or stolen device is then readable unless BitLocker is turned on some other way.',
    'PreventDeviceEncryption not set to 1', 'Not set: Windows encrypts devices that qualify', 'None',
    'Read-only. Delete the value to let Windows encrypt the drive of a device that qualifies; where BitLocker is managed another way (DATA-BITLOCKER passes), the value does not matter.', N,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\BitLocker', 'PreventDeviceEncryption', 0, eff=0, cmp='in', ok=[0], readonly=True)],
    basis='VERIFIED: BitLocker overview, "Disable device encryption" (PreventDeviceEncryption REG_DWORD 1; keep device encryption on for any systems that support it; 24H2 removed the DMA and HSTI/Modern Standby prerequisites). The page names no other value and no first build.',
    refs=[R_BITLOCKER])
chk('DATA-RECALL', 'DATA', 'Recall snapshots disabled (Copilot+ PCs)', 'Medium', ['T1113', 'T1005'],
    'Recall stores periodic screen snapshots and a searchable index. A compromised session or an attacker with the user\'s access can mine it for secrets.',
    'AllowRecallEnablement = 0; DisableAIDataAnalysis = 1', 'Available on Copilot+ PCs, off until the user opts in', 'Medium',
    'Removes the Recall component; enabling it again needs the policy reversed and the feature re-added.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'AllowRecallEnablement', 0, eff=None, absentStatus='Info'),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'DisableAIDataAnalysis', 1, eff=0)],
    applies={'minBuild': 26100, 'requiresFn': 'Test-PlRecallInstalled', 'requiresAbsent': 'Pass', 'requiresText': NO_RECALL},
    basis='VERIFIED: Policy CSP WindowsAI and Manage Recall (Recall is the optional feature "Recall", on Copilot+ PCs only); 1.24.0: a PC without it passes, as Recall is the risk (docs/REVIEW.md)', refs=[R_WINAI, R_RECALL])

# =========================================================== SVC
chk('SVC-DEFENDER', 'SVC', 'Microsoft Defender Antivirus service running', 'Critical', ['T1685'],
    'Stopping or disabling WinDefend removes antivirus protection entirely.',
    'WinDefend Automatic and Running', 'Automatic, Running', 'None', 'Protected service: Palisade reports it but cannot change it.', N,
    targets=[svc('WinDefend', 'Automatic', 'Running', okStart=['Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=False, readonly=True)],
    applies=DEFENDER, basis='INFERENCE: Defender service names')
chk('SVC-FIREWALL', 'SVC', 'Windows Defender Firewall and BFE services running', 'Critical', ['T1686.003'],
    'The firewall (mpssvc) and Base Filtering Engine (BFE) must run for any filtering, including IPsec and WFP-based EDR network isolation.',
    'mpssvc and BFE Automatic and Running', 'Automatic, Running', 'None', 'Protected services: reported only.', N,
    targets=[svc('mpssvc', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True),
             svc('BFE', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True)],
    basis='INFERENCE: service names')
chk('SVC-EVENTLOG', 'SVC', 'Windows Event Log service running', 'Critical', ['T1685.001', 'T1685.005'],
    'Stopping EventLog (or suspending its threads) blinds every log-based detection.',
    'EventLog Automatic and Running', 'Automatic, Running', 'None', 'Protected service: reported only.', N,
    targets=[svc('EventLog', 'Automatic', 'Running', okStart=['Automatic'], okStatus=['Running'], absentOk=False, readonly=True)],
    basis='INFERENCE: service name')
chk('SVC-WSC', 'SVC', 'Security Center and Security Health services running', 'High', ['T1685'],
    'Security Center aggregates AV/firewall health; stopping it hides security warnings from the user.',
    'wscsvc and SecurityHealthService running', 'Running', 'None', 'Reported only.', N,
    targets=[svc('wscsvc', 'AutomaticDelayed', 'Running', okStart=['Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=False, readonly=True),
             svc('SecurityHealthService', 'Manual', 'Running', okStart=['Manual', 'Automatic', 'AutomaticDelayed'], okStatus=['Running'], absentOk=True, readonly=True)],
    basis='INFERENCE: service names')
chk('SVC-WU', 'SVC', 'Windows Update service not disabled', 'High', ['T1685'],
    'Disabling wuauserv is a common "tuning" and malware tactic that silently stops patching.',
    'wuauserv start type not Disabled', 'Manual (trigger start)', 'Low', 'Restores the ability to install updates.', E,
    targets=[svc('wuauserv', 'Manual', None, okStart=['Manual', 'Automatic', 'AutomaticDelayed'], defStart='Manual', absentOk=False)],
    basis='INFERENCE: service name')
chk('SVC-SENSE', 'SVC', 'Defender for Endpoint sensor running (if onboarded)', 'High', ['T1685'],
    'If the MDE sensor is installed but not running, the device is dark to the SOC.',
    'Sense Running', 'Present and stopped until the PC is onboarded', 'None', 'Reported only.', N,
    targets=[svc('Sense', 'Automatic', 'Running', okStart=['Automatic', 'AutomaticDelayed', 'Manual'], okStatus=['Running'], absentOk=False, readonly=True)],
    applies={'requiresFn': 'Test-PlMdeOnboarded', 'requiresText': 'This PC is not onboarded to Microsoft Defender for Endpoint, so its sensor (the Sense service) is not meant to run.'},
    basis='INFERENCE: MDE sensor service name; VERIFIED: OnboardingState = 1 under HKLM\\SOFTWARE\\Microsoft\\Windows Advanced Threat Protection\\Status is the compliance rule Microsoft gives for an onboarded device; INFERENCE: the OnboardingInfo policy, which onboards it, counts as set up to be',
    refs=['https://learn.microsoft.com/en-us/defender-endpoint/configure-endpoints-sccm', 'https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-onboarding'])
HK_GPREG = r'HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
chk('SVC-GPREAPPLY', 'SVC', 'Group Policy reapplies registry policies even when unchanged', 'Low', ['T1112'],
    'By default Windows applies the registry part of Group Policy only when a GPO changes, so a policy value that a local administrator, a tool or malware changes (turning off Defender or the firewall, for example) stays changed until someone edits the GPO. Reprocessing at every background refresh puts the domain values back within about 90 minutes.',
    'NoGPOListChanges = 0 (process even if the Group Policy objects have not changed), NoBackgroundPolicy = 0 (apply during background processing)',
    'Not configured: registry policy is applied in the background, but only when a GPO changed', 'Low',
    'Registry policies are rewritten at every background refresh, which takes a little longer; a local change to a value that Group Policy manages is undone at the next refresh.', N,
    targets=[reg(HK_GPREG, 'NoGPOListChanges', 0, eff=1), reg(HK_GPREG, 'NoBackgroundPolicy', 0, eff=0)],
    applies=DOMAIN,
    basis='INFERENCE: Windows 10 22H2 security baseline and DISA Windows 10 STIG V-63609 as transcribed by HardeningKitty (Configure registry policy processing, both options 0); not in the Windows 11 25H2 baseline',
    refs=['https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724',
          'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-grouppolicy'])

# =========================================================== PERS
# =========================================================== Coverage additions (v1.1)
chk('UPD-WSUS', 'UPD', 'WSUS update source uses HTTPS', 'High', ['T1557', 'T1072'],
    'When a device takes updates from a WSUS server over plain HTTP, anyone on the network path can tamper with update metadata and get malicious software installed on the client.',
    'WUServer and WUStatusServer use https:// (or WSUS is not used)', 'Not configured: updates come from Microsoft Update over HTTPS', 'None',
    'Read-only. Configure TLS on the WSUS server and point the policy at https://<fqdn>:8531.', N,
    eval_='Test-PlWsusTransport',
    basis='VERIFIED: Microsoft Learn, Configure WSUS section 2.3 (use TLS; without it an attacker can install malicious software on clients)', refs=[R_WSUS])
chk('PLAT-SBCERT', 'PLAT', 'Secure Boot trusts the 2023 Microsoft certificates', 'High', ['T1542.003'],
    'The 2011 Microsoft Secure Boot CAs expired in June 2026 (KEK CA, UEFI CA) and October 2026 (Windows Production PCA). Devices left on the 2011 chain still boot, but can no longer receive boot manager updates, DB/DBX revocations or fixes for new boot-level vulnerabilities.',
    'UEFICA2023Status = Updated, and UEFICA2023Error absent or 0',
    'Rolled out by Windows Update in phases; some devices need an OEM firmware update first', 'None',
    'Read-only. Install the latest cumulative update and OEM firmware. IT-managed devices can start the update with the AvailableUpdates value described in KB5068202.', N,
    eval_='Test-PlSecureBootCerts', admin=True,
    basis='VERIFIED: KB5062710 and KB5079373 (expiry dates and impact); KB5068202 (Servicing registry values: UEFICA2023Status is Updated once all new keys and the new boot manager are in place; WindowsUEFICA2023Capable is for reference only and not to be used for the status)', refs=[R_SBCERT, R_SBEXPIRE, R_SBKEYS])
chk('PLAT-SBOPTOUT', 'PLAT', 'Windows is not kept from updating the Secure Boot certificates', 'Medium', ['T1542.003'],
    'Windows Update replaces the Secure Boot certificates of 2011, which expire from June 2026, with those of 2023. HighConfidenceOptOut = 1 keeps this PC out of that automatic rollout, so it stays on certificates that can no longer sign boot manager fixes and revocations.',
    'HighConfidenceOptOut absent or 0', 'Not set: in the automatic rollout', 'Medium',
    'Windows may then update the Secure Boot variables of the firmware as its rollout reaches this PC. That firmware change cannot be undone from Windows, and Palisade does not make it: it only removes the opt-out.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot', 'HighConfidenceOptOut', 0, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5068202 (HighConfidenceOptOut = 1 opts out of the automatic deployment through updates) and SecureBoot.admx of Windows (key SYSTEM\\CurrentControlSet\\Control\\SecureBoot, enabled 1, disabled 0; the policy is named for the deployment, its value opts out)',
    refs=[R_SBKEYS])
HK_FSCTL = r'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem'
HK_KERNELPOL = r'HKLM\SYSTEM\CurrentControlSet\Policies'
chk('PLAT-REFSREMOVABLE', 'PLAT', 'ReFS volumes on removable disks are not mounted', 'Low', ['T1091'],
    'Windows reads the file system of a disk in its core as soon as the disk is connected, so a disk with a manipulated file system is a way in. ReFS on a removable disk is no supported configuration, and since the update of October 13, 2026 Windows can refuse to mount it.',
    'RefsRemovableDeviceMountPolicy = 2 (block)', 'Not set: 1, audit only; Microsoft announced blocking as the default for January 2027', 'Low',
    'ReFS volumes on USB disks and other external disks can no longer be opened on this PC; copy their data to a supported disk first. NTFS, exFAT and FAT disks are not affected. A restart is needed.', S, reboot=True,
    targets=[reg(HK_FSCTL, 'RefsRemovableDeviceMountPolicy', 2, eff=None, absentStatus='Info', policy=(HK_KERNELPOL, 'RefsRemovableDeviceMountPolicy')),
             reg(HK_KERNELPOL, 'RefsRemovableDeviceMountPolicy', 2, eff=None, absentStatus='Info', local=(HK_FSCTL, 'RefsRemovableDeviceMountPolicy'))],
    applies={'minUpdate': _REFS_2026_10},
    basis='VERIFIED: KB5130741 (RefsRemovableDeviceMountPolicy, DWORD, 0 off, 1 audit, 2 block; the Group Policy value under HKLM\\SYSTEM\\CurrentControlSet\\Policies wins over the one under Control\\FileSystem; restart needed); the builds from the page of each update of October 13, 2026', refs=[R_REFSMOUNT, R_WIN11REL])
chk('PLAT-DMA', 'PLAT', 'Kernel DMA Protection blocks incompatible external devices', 'Medium', ['T1200'],
    'Thunderbolt/USB4 and other external PCIe devices can read and write memory directly (DMA). Kernel DMA Protection isolates devices whose drivers support DMA remapping; the enumeration policy decides what happens to devices whose drivers do not.',
    'DeviceEnumerationPolicy = 0 (block all incompatible devices)', '1: incompatible devices start only after sign-in or unlock', 'Medium',
    'Docks, eGPUs and capture devices whose drivers lack DMA remapping stop working until the vendor ships a compatible driver. Only effective where the firmware supports Kernel DMA Protection.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection', 'DeviceEnumerationPolicy', 0, eff=1, cmp='in', ok=[0])],
    applies={'notFamilies': ['Home'], 'minBuild': 17763}, basis='VERIFIED: Policy CSP DmaGuard DeviceEnumerationPolicy (0 block all, 1 default, 2 allow all; Pro and above, build 17763+)', refs=[R_DMA],
    vmNote='A virtual machine has no Thunderbolt or other external PCIe ports of its own: Kernel DMA Protection matters on the computer that hosts it.')
chk('PLAT-SPECEXEC', 'PLAT', 'Spectre/Meltdown kernel mitigations not disabled', 'High', ['T1212', 'T1068'],
    'FeatureSettingsOverride with bit 0 or 1 set turns off the Windows mitigations for CVE-2017-5715 (Spectre variant 2) and CVE-2017-5754 (Meltdown), so unprivileged code can read kernel or other-process memory on affected CPUs. It is usually set to win back performance.',
    'FeatureSettingsOverride bits 0 and 1 clear (or the values absent)', 'Absent: mitigations on for client Windows', 'None',
    'Read-only. Delete FeatureSettingsOverride and FeatureSettingsOverrideMask (or set the override to 0 with mask 3) and restart.', N,
    eval_='Test-PlSpecExec',
    basis='VERIFIED: KB4073119 (override 3 + mask 3 disables both mitigations, 0 + mask 3 enables); INFERENCE: bit 0 = CVE-2017-5715, bit 1 = CVE-2017-5754', refs=[R_SPEC])
chk('EXEC-CERTPAD', 'EXEC', 'Strict Authenticode padding check on (CVE-2013-3900)', 'Medium', ['T1553.002', 'T1027'],
    'Without the stricter check, data appended to the signature area of a signed PE file does not invalidate the signature, so a signed binary can carry an extra payload and still show as validly signed. CISA lists CVE-2013-3900 as known exploited.',
    'EnableCertPaddingCheck = 1 (DWORD) under Wintrust\\Config, native and WOW6432Node', 'Not set: the stricter check is dormant', 'Low',
    'Installers that append data after their signature show as unsigned and may be blocked. Applies to newly started processes; restart recommended.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, eff=0, cmp='ge'),
             reg(r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, eff=0, cmp='ge')],
    basis='VERIFIED: MSRC CVE-2013-3900 FAQ (REG_DWORD; any non-zero value enables; revision 2.3 corrected REG_SZ); CISA KEV (added 2022-01-10)', refs=[R_PADDING, R_KEV])
chk('CRED-ARSO', 'CRED', 'No automatic sign-in after restarts (ARSO)', 'Low', ['T1003.004'],
    'Automatic Restart Sign-On saves the last user\'s credentials as an LSA secret so Windows can sign them in and lock the session after an update restart. Disabling it keeps those credentials off the device.',
    'DisableAutomaticRestartSignOn = 1', 'Not configured: ARSO on for client editions', 'Low',
    'After update restarts the user signs in manually; lock-screen apps start only after sign-in.', E,
    targets=[reg(HK_POL_SYS, 'DisableAutomaticRestartSignOn', 1, eff=0)],
    basis='VERIFIED: Winlogon ARSO documentation (1 disables; credentials stored as an LSA secret); DISA STIG requires 1', refs=[R_ARSO])
chk('CRED-HIVEACL', 'CRED', 'SAM, SYSTEM and SECURITY hives not readable by users (HiveNightmare)', 'Critical', ['T1003.002', 'T1068'],
    'CVE-2021-36934 left the registry hive files readable by BUILTIN\\Users, so any user could copy SAM/SYSTEM/SECURITY from a shadow copy and extract local password hashes and LSA secrets. The update alone does not fix existing ACLs or shadow copies. CISA lists it as known exploited.',
    'No read access for Users, Authenticated Users or Everyone on %windir%\\System32\\config\\SAM, SYSTEM and SECURITY', 'Administrators and SYSTEM only', 'None',
    'Read-only. Fix: icacls %windir%\\system32\\config\\*.* /inheritance:e, then delete shadow copies made before the fix (KB5005357) and create a new restore point.', N,
    eval_='Test-PlHiveAcl', admin=True,
    basis='VERIFIED: MSRC CVE-2021-36934 workaround and FAQ; KB5005357; CISA KEV (added 2022-02-10)', refs=[R_HIVE, R_HIVEKB, R_KEV])
chk('LOG-MININT', 'LOG', 'MiniNt key absent (event logging not suppressed)', 'Critical', ['T1685.001'],
    'Creating HKLM\\SYSTEM\\CurrentControlSet\\Control\\MiniNt makes Windows treat itself as WinPE after the next restart, and the Event Log service stops writing events. A normal installation never has this key.',
    'Key absent', 'Absent', 'None', 'Read-only. Delete the key, restart, and find out who created it (registry auditing, Sysmon event 12).', N,
    eval_='Test-PlMiniNt',
    basis='VERIFIED: MITRE ATT&CK T1685.001 and CAR-2022-03-001 (MiniNt key creation disables event logging after a reboot)', refs=[R_CARMININT])
chk('LOG-AUTOLOGGER', 'LOG', 'Event Log and Defender autologger sessions enabled', 'High', ['T1685.001'],
    'Setting Start = 0 on the EventLog-* autologger sessions stops those logs from being written after the next restart, without touching the Event Log service or the audit policy. The same value on DefenderApiLogger and DefenderAuditLogger silences the trace sessions that record Defender activity.',
    'Start = 1 for EventLog-Application, EventLog-System, EventLog-Security, DefenderApiLogger and DefenderAuditLogger', '1', 'None', 'Restart required for a change to take effect.', E,
    targets=[reg('HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\EventLog-' + n, 'Start', 1, def_=1, eff=None, absentStatus='Warn')
             for n in ('Application', 'System', 'Security')] +
            [reg('HKLM\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger\\' + n, 'Start', 1, def_=1, eff=None, absentStatus='Info')
             for n in ('DefenderApiLogger', 'DefenderAuditLogger')],
    reboot=True, admin=True,
    basis='VERIFIED: MITRE ATT&CK T1685.001 (autologger Start value); INFERENCE: default value 1 (read on Windows 10 22H2 and Windows 11 24H2); the Defender sessions after the SigmaHQ rule on disabled autologger sessions, a missing Defender session reads as Info')
chk('NET-SPOOLRPC', 'NET', 'Print Spooler RPC packet privacy enforced (CVE-2021-1678)', 'Medium', ['T1557'],
    'RpcAuthnLevelPrivacyEnabled = 0 lowers the authentication level of the IRemoteWinspool RPC interface and reopens the relay path fixed for CVE-2021-1678.',
    'RpcAuthnLevelPrivacyEnabled absent or 1', 'Enforced (1) since the September 14, 2021 updates', 'Low',
    'Only print clients without the January 2021 update fail to print. Restart the spooler or the device.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', 1, eff=0, effRules=[{'minUpdate': _B2021_09, 'eff': 1}])],
    basis='VERIFIED: KB4599464 (REG_DWORD; 1 enforces, 0 not recommended; default 1 from the 2021-09-14 updates); the builds from the page of each of those updates', refs=[R_SPOOLRPC, R_PRINTCSP])
chk('EXEC-SAFEDLL', 'EXEC', 'Safe DLL search mode not disabled', 'Medium', ['T1574.001'],
    'SafeDllSearchMode = 0 makes Windows search the current folder before the system folders when loading DLLs, so a DLL planted next to a document or in a working folder is loaded instead of the system copy.',
    'SafeDllSearchMode absent or 1', 'Absent (enabled)', 'None', 'No expected breakage. Restart required.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager', 'SafeDllSearchMode', 1, eff=1)], reboot=True,
    basis='VERIFIED: Dynamic-link library search order (enabled by default; 0 disables)', refs=[R_DLLORDER])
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
HK_APPINST = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'
HK_SYSPOL = r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'
NETFX = [r'HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319',
         r'HKLM\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727']
chk('EXEC-WINGET', 'EXEC', 'App Installer link installs and winget safety overrides blocked', 'Medium', ['T1204.002', 'T1566.002', 'T1105'],
    'The ms-appinstaller link handler lets a web page start an MSIX install directly; several ransomware-linked groups used it in late 2023 to get past SmartScreen and download warnings. The winget overrides let a user skip installer hash validation and the malware scan of archives.',
    'EnableMSAppInstallerProtocol = 0, EnableHashOverride = 0, EnableLocalArchiveMalwareScanOverride = 0, EnableLocalManifestFiles = 0',
    'Link installs blocked by App Installer 1.21.3421.0 and later; users may turn on the hash override and install from local manifests; archive scan override follows winget admin settings',
    'Low', 'Websites can no longer open App Installer directly; download the .msix or .appinstaller file and open it instead.', E,
    targets=[reg(HK_APPINST, 'EnableMSAppInstallerProtocol', 0, eff=0), reg(HK_APPINST, 'EnableHashOverride', 0, eff=1),
             reg(HK_APPINST, 'EnableLocalArchiveMalwareScanOverride', 0, eff=0), reg(HK_APPINST, 'EnableLocalManifestFiles', 0, eff=1)],
    toggle='App Installer link installs and winget overrides blocked', applies={'minBuild': 17763},
    basis='VERIFIED: Policy CSP DesktopAppInstaller (not configured: link installs blocked, hash override and local manifests allowed; local manifests from Windows 11 22H2) and MSRC App Installer advisory; INFERENCE: winget admin settings keep the archive scan override off when the policy is not configured',
    refs=[R_APPINST, R_APPINSTABUSE])
chk('LOG-PS7SBL', 'LOG', 'PowerShell 7 script block logging on', 'High', ['T1059.001', 'T1027'],
    'PowerShell 7 (pwsh.exe) has its own policy key, so turning on script block logging for Windows PowerShell does not cover it. An attacker who finds pwsh.exe installed can run code that LOG-SBL never records.',
    'PowerShellCore EnableScriptBlockLogging = 1', 'Off (only suspicious blocks are auto-logged)', 'Low',
    'Increases PowerShellCore/Operational log volume; run RegisterManifest.ps1 from the PowerShell 7 folder if that log is missing.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, eff=0)],
    toggle='PowerShell 7 script block logging on', applies={'requiresFn': 'Test-PlPwsh7Installed', 'requiresText': 'PowerShell 7 (pwsh.exe) is not installed on this PC.'},
    basis='VERIFIED: about_Logging_Windows (PowerShellCore policy key, PowerShellCore/Operational log, event provider registration)', refs=[R_PSLOG])
chk('LOG-TASKSCHED', 'LOG', 'Task Scheduler history (operational log) on', 'Medium', ['T1053.005'],
    'Scheduled tasks are a top persistence and lateral-movement tool. With the Task Scheduler operational log off there is no record of which task ran, when, or what it started.',
    'Microsoft-Windows-TaskScheduler/Operational enabled', 'Off on client Windows (Task Scheduler shows "Enable All Tasks History")', 'Low',
    'Adds a small, busy log (default 10 MB, overwritten as it fills).', E,
    targets=[evle('Microsoft-Windows-TaskScheduler/Operational')], toggle='Task Scheduler history on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: the log is disabled by default on client editions',
    refs=[R_WEVTUTIL])
chk('LOG-CHANNELS', 'LOG', 'Event logs that record attack activity are not switched off', 'Medium', ['T1685.001'],
    'Switching off a log such as PowerShell/Operational, WMI-Activity or the Remote Desktop logs with one wevtutil command removes the record of what an attacker does next, without stopping the Event Log service or touching the audit policy.',
    'No findings', 'n/a', 'None',
    'Read-only. Every event log is listed on the Running & Persistence tab (kind EventLog), where each can be switched on or off with journaling.', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: which logs record attack activity, and that Windows 10 and 11 write them by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL, 'https://attack.mitre.org/techniques/T1685/001/'])
chk('LOG-CLEARED', 'LOG', 'No event log was cleared', 'Medium', ['T1685.005'],
    'Clearing the Security log, or any other, removes the record of what an attacker did before. Windows writes one event when it happens: 1102 in the Security log, 104 in the System log. They stay until the log overwrites them.',
    'No findings', 'n/a', 'None',
    'Read-only. Each time a log was cleared is listed on the Running & Persistence tab (kind Log cleared), with when and by which account.', N,
    eval_='Test-PlInventoryFinding', stage='Post', admin=True,
    basis='VERIFIED: event 1102 (The audit log was cleared, Microsoft Learn) and MITRE ATT&CK T1685.005; INFERENCE: event 104 of the Event Log provider in the System log',
    refs=['https://attack.mitre.org/techniques/T1685/005/', 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102'])
chk('LOG-DNSCLIENT', 'LOG', 'DNS client log (operational) on', 'Low', ['T1071.004', 'T1568'],
    'Malware finds its servers by name. With the DNS client operational log on, the names this PC looked up, and when, are on record for an investigation; without it, they are nowhere on the PC.',
    'Microsoft-Windows-DNS-Client/Operational enabled', 'Off', 'Low',
    'A busy log: at its default 1 MB it holds only the most recent lookups, so raise its size for a longer history. It records every name looked up, which shows where users browse.', S,
    targets=[evle('Microsoft-Windows-DNS-Client/Operational')], toggle='DNS client log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
chk('LOG-USBDEVICES', 'LOG', 'Device connection log (DriverFrameworks-UserMode) on', 'Low', ['T1091', 'T1052.001', 'T1200'],
    'USB drives and other devices are a way in and a way out. The DriverFrameworks-UserMode operational log records when such a device was connected, which the System log alone does not show for every device.',
    'Microsoft-Windows-DriverFrameworks-UserMode/Operational enabled', 'Off', 'Low',
    'A small log (default 1 MB) that grows only when devices come and go.', S,
    targets=[evle('Microsoft-Windows-DriverFrameworks-UserMode/Operational')], toggle='Device connection log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
chk('LOG-PRINTSVC', 'LOG', 'Print service log (operational) on', 'Low', ['T1547.012', 'T1068'],
    'Printer drivers have been a way to run code as SYSTEM (PrintNightmare). The PrintService operational log records printer drivers and printers being added, which is how such an attack shows; it also records print jobs.',
    'Microsoft-Windows-PrintService/Operational enabled', 'Off', 'Low',
    'A small log (default 1 MB). It records the name of every printed document and who printed it.', S,
    targets=[evle('Microsoft-Windows-PrintService/Operational')], toggle='Print service log on',
    basis='VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)',
    refs=[R_WEVTUTIL])
chk('NET-DOTNETTLS', 'NET', '.NET Framework apps use the OS TLS defaults and strong cryptography', 'Medium', ['T1557', 'T1689'],
    'Apps built for older .NET Framework versions pick their own TLS versions and can fall back to TLS 1.0 or weak ciphers. These values make every .NET Framework app (64-bit and 32-bit, 2.0 and 4.x runtimes) follow the operating system TLS settings.',
    'SchUseStrongCrypto = 1 and SystemDefaultTlsVersions = 1 for v2.0.50727 and v4.0.30319, 64-bit and 32-bit',
    'Not set: depends on the version each app targets', 'Low',
    'Old .NET apps that talk to servers offering only TLS 1.0 or weak ciphers can stop connecting; restart those apps to pick up the change.', E,
    targets=[reg(p, n, 1) for p in NETFX for n in ('SchUseStrongCrypto', 'SystemDefaultTlsVersions')],
    basis='VERIFIED: Transport Layer Security best practices with the .NET Framework (registry values, both runtimes and both views)', refs=[R_DOTNETTLS])
chk('NET-SMBNTLMBLOCK', 'NET', 'SMB client blocks NTLM (Kerberos only)', 'Medium', ['T1187', 'T1557.001', 'T1550.002'],
    'An SMB client that still answers with NTLM can be lured to an attacker share that captures or relays the hash. Windows 11 24H2 can refuse NTLM for outbound SMB entirely.',
    'Set-SmbClientConfiguration -BlockNTLM $true', 'False (NTLM allowed)', 'High',
    'Shares that need NTLM stop working: NAS boxes and workgroup PCs with local accounts, and shares opened by IP address. Add exceptions with the "Block NTLM Server Exception List" policy.', N,
    targets=[smb('Client', 'BlockNTLM', True, def_=False)], applies={'minBuild': 26100},
    basis='VERIFIED: Block NTLM connections on SMB (Windows 11 24H2 and Windows Server 2025, Set-SmbClientConfiguration -BlockNTLM, exception list policy)', refs=[R_SMBNTLM, R_SMBHARD])
chk('NET-WPRANK', 'NET', 'Windows prefers its own IPP class driver for printers (Windows Ready Print driver ranking)', 'Low', ['T1068'],
    'With Windows Ready Print driver ranking, Windows chooses the Microsoft IPP Class Driver for printers that support the Internet Printing Protocol, over the network or over USB, instead of a driver of the printer maker. Fewer third-party printer drivers run in the spooler. The Windows 11 26H2 security baseline sets it.',
    'UseWindowsReadyPrintDriverRankingGroupPolicy absent or 1', 'Enabled (1, the policy default)', 'Low',
    'Printers that support IPP get the Microsoft class driver when they are added; features only a maker\'s driver offers are not available for them.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking', 'UseWindowsReadyPrintDriverRankingGroupPolicy', 1, eff=1)],
    applies={'minBuild': 26100},
    basis='VERIFIED: Printing.admx of Windows 11 26H2, policy ConfigureWindowsReadyPrintDriverRanking (value UseWindowsReadyPrintDriverRankingGroupPolicy, 1 enabled, 0 disabled, supportedOn Windows 11 24H2); Policy CSP Printers (1, Enabled, the default); the Windows 11 26H2 security baseline (Enabled)',
    refs=[R_PRINTCSP, R_BASE26])
chk('NET-WPP', 'NET', 'Windows protected print mode (review)', 'Low', ['T1068', 'T1547.012'],
    'Windows protected print mode runs printing on the modern print stack only and refuses third-party printer drivers, which removes the class of spooler driver bugs behind PrintNightmare.',
    'Configure Windows protected print = Enabled', 'Off', 'None',
    'Read-only. Turning it on uninstalls printers that use third-party drivers and deletes those drivers; check that your printers are Mopria certified first.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP', 'WindowsProtectedPrintGroupPolicyState', 1, cmp='in', ok=[1],
                 readonly=True, absentStatus='Info')],
    applies={'minBuild': 26100},
    basis='VERIFIED: Windows protected print mode (driver removal, Mopria) and the enterprise policy page; INFERENCE: policy value name as audited by CIS (not documented by Microsoft)',
    refs=[R_WPP, R_WPPENT])
chk('NET-IPPS', 'NET', 'IPP printers installed only when they support IPPS', 'Low', ['T1040', 'T1557'],
    'IPP without TLS sends print jobs, and the documents in them, in clear text over the network, where anyone on the path can read or change them.',
    'RequireIpps = 1', 'Not set (0): IPP printers without IPPS can be installed', 'Medium',
    'Installing an IPP printer that does not support IPPS is refused. The policy page says nothing about printers installed before.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP', 'RequireIpps', 1, eff=0, cmp='in', ok=[1])],
    applies={'minBuild': 26100, 'minUbr': 4770},
    basis='VERIFIED: Policy CSP Printers, RequireIppsPolicy (0 default, Disabled; 1, only IPP printers which support IPPS can be installed; Windows 11, version 24H2 with KB5062660 [10.0.26100.4770] and later)',
    refs=[R_PRINTERSCSP])
# ================================================================ 1.19 additions (Windows 11 security gap research, 2026-12-11)
# Each was read on the Microsoft page in its refs; docs/REVIEW.md (1.19.0) lists what was looked at and left out.
chk('PRIV-UIADESKTOP', 'PRIV', 'UIAccess programs cannot switch off the secure desktop for elevation', 'Medium', ['T1548.002'],
    'With EnableUIADesktopToggle = 1, a program that has UIAccess (an accessibility tool, or anything that can pass as one) turns off the secure desktop for elevation prompts, so other programs on the desktop can see the prompt and send input to it.',
    'EnableUIADesktopToggle = 0', 'Disabled (0)', 'Low', 'Remote assistance tools that answer elevation prompts for the user stop doing so; the user answers them on the secure desktop.', E,
    targets=[reg(HK_POL_SYS, 'EnableUIADesktopToggle', 0, eff=0)],
    basis='VERIFIED: UAC settings and configuration ("Allow UIAccess applications to prompt for elevation without using the secure desktop": EnableUIADesktopToggle, 0 default disabled, 1 enabled)', refs=[R_UACSET])
chk('NET-TLSKEYMIN', 'NET', 'TLS clients refuse Diffie-Hellman and RSA keys shorter than 2048 bits', 'Low', ['T1557'],
    'Unless told otherwise, Schannel accepts 1024-bit Diffie-Hellman and RSA keys from servers. Keys that short are within reach of a well-funded attacker, and Microsoft has deprecated RSA keys under 2048 bits for TLS.',
    'ClientMinKeyBitLength >= 2048 for Diffie-Hellman and PKCS', 'Not set: 1024 bits minimum', 'Medium',
    'TLS connections to servers that still use 1024-bit keys fail; such servers are rare but turn up on old appliances and printers.', S,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman', 'ClientMinKeyBitLength', 2048, eff=1024, cmp='ge'),
             reg(r'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\PKCS', 'ClientMinKeyBitLength', 2048, eff=1024, cmp='ge')],
    basis='VERIFIED: TLS registry settings (ClientMinKeyBitLength under KeyExchangeAlgorithms\\Diffie-Hellman and \\PKCS; if not configured, 1024 bits is the minimum; added in Windows 10 1507)', refs=[R_TLSREG])
chk('DATA-BLPINEXCEPT', 'DATA', 'Devices cannot opt out of the BitLocker startup PIN', 'Medium', ['T1005', 'T1200'],
    'The policy "Allow devices compliant with InstantGo or HSTI to opt out of pre-boot PIN" overrides a startup PIN that the BitLocker policy requires, so a stolen laptop unlocks with the TPM alone.',
    'OSEnablePreBootPinExceptionOnDECapableDevice absent or 0', 'Not set', 'Low', 'Devices that qualify keep asking for the startup PIN that the BitLocker policy requires.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\FVE', 'OSEnablePreBootPinExceptionOnDECapableDevice', 0, eff=0)], applies={'notFamilies': ['Home'], 'minBuild': 15063},
    basis='VERIFIED: Policy CSP BitLocker (OSEnablePreBootPinExceptionOnDECapableDevice; overrides the "Require startup PIN with TPM" options; Windows 11 21H2 and later, Pro, Enterprise, Education); VERIFIED: the Group Policy template VolumeEncryption.admx of Windows 10 22H2, supportedOn "At least Windows Server 2016, Windows 10 Version 1703" (read 2026-12-12)', refs=[R_BLCSP])
chk('DATA-RECALLEXPORT', 'DATA', 'Recall snapshots cannot be exported', 'Low', ['T1113', 'T1005'],
    'Where it is offered, exporting Recall lets a user hand their snapshots and the index to an app or website. An attacker in the session, or a user tricked into it, gets the whole history of the screen.',
    'AllowRecallExport absent or 0', 'Not allowed (0)', 'Low', 'Recall export is not offered.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI', 'AllowRecallExport', 0, eff=0)],
    applies={'minBuild': 26100, 'requiresFn': 'Test-PlRecallInstalled', 'requiresAbsent': 'Pass', 'requiresText': NO_RECALL},
    basis='VERIFIED: Policy CSP WindowsAI AllowRecallExport (0 default, not allowed; 1 allowed; Enterprise and Education in the European Economic Area)', refs=[R_WINAI])
chk('EXEC-EDGESSFILES', 'EXEC', 'Microsoft Edge SmartScreen download warnings cannot be bypassed', 'Medium', ['T1204.002', 'T1566.002'],
    'EXEC-EDGESS stops users clicking past SmartScreen warnings about sites. Downloads have a policy of their own: without it, a user can still keep a file that SmartScreen flagged as unverified.',
    'PreventSmartScreenPromptOverrideForFiles = 1', 'Not set: users can keep unverified downloads', 'Low',
    'Users cannot keep downloads that SmartScreen warns about. Edge honours the policy only on devices joined to a domain, joined to Microsoft Entra ID or enrolled in device management.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Edge', 'PreventSmartScreenPromptOverrideForFiles', 1, eff=0)],
    applies={'managed': True, 'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT, 'why': 'Microsoft Edge ignores this policy elsewhere; EXEC-SMARTSCREEN covers SmartScreen in Windows itself.'},
    basis='VERIFIED: Microsoft Edge policy PreventSmartScreenPromptOverrideForFiles (REG_DWORD; enabled, users cannot ignore SmartScreen warnings about downloads; available only on managed Windows devices)', refs=[R_EDGEPOL + 'preventsmartscreenpromptoverrideforfiles'])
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
chk('EXEC-EDGEEXT', 'EXEC', 'Microsoft Edge loads no extension that other software installs, and no unpacked one', 'Medium', ['T1176.001'],
    'Software can add an extension to Edge by writing to the registry or a preference file, without the user installing it, and developer mode lets anyone load an unpacked extension from a folder. An extension can read every page the user opens, with passwords and session cookies.',
    'BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow)', 'Not set: both allowed', 'Low',
    'Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the store, and those an administrator sets by policy, keep working.', S,
    targets=[reg(EDGE_POL, 'BlockExternalExtensions', 1, eff=0), reg(EDGE_POL, 'ExtensionDeveloperModeSettings', 1, eff=0)],
    applies={'requiresFn': 'Test-PlEdgeInstalled', 'requiresText': NO_EDGE_TEXT},
    basis='VERIFIED: Microsoft Edge policies BlockExternalExtensions (REG_DWORD, 1 blocks external extensions; Edge 88 and later; read at browser start) and ExtensionDeveloperModeSettings (0 allow, 1 disallow; Edge 128 and later); neither page limits the policy to managed devices',
    refs=[R_EDGEPOL + 'blockexternalextensions', R_EDGEPOL + 'extensiondevelopermodesettings', R_T1176])
chk('EXEC-CHROMEEXT', 'EXEC', 'Google Chrome loads no extension that other software installs, and no unpacked one', 'Medium', ['T1176.001'],
    'As in Edge: software can add an extension to Chrome through the registry or a preference file, and developer mode loads unpacked extensions from a folder. An extension can read every page the user opens, with passwords and session cookies.',
    'BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow)', 'Not set: both allowed', 'Low',
    'Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the Chrome Web Store, and those an administrator sets by policy, keep working.', S,
    targets=[reg(CHROME_POL, 'BlockExternalExtensions', 1, eff=0), reg(CHROME_POL, 'ExtensionDeveloperModeSettings', 1, eff=0)],
    applies={'requiresFn': 'Test-PlChromeInstalled', 'requiresText': NO_CHROME_TEXT},
    basis='VERIFIED: Chromium policy definitions BlockExternalExtensions (Chrome 80 and later; true blocks external extensions) and ExtensionDeveloperModeSettings (Chrome 128 and later; 0 allow, 1 disallow); neither is limited to managed devices. INFERENCE: the registry key, by the layout of the Chrome policies Palisade already reads (ExtensionInstallForcelist)',
    refs=[R_CHROMEPOL + 'BlockExternalExtensions.yaml', R_CHROMEPOL + 'ExtensionDeveloperModeSettings.yaml', R_T1176])
chk('LOG-AUD-WFP', 'LOG', 'Audit: blocked network connections (Filtering Platform Connection)', 'Medium', ['T1686.003', 'T1046'],
    'Failure events of Filtering Platform Connection (5157, 5031) record every connection the firewall blocked, with the program and both addresses, which shows scans and blocked command-and-control traffic.',
    'Filtering Platform Connection: Failure', 'No Auditing', 'Low',
    'On a PC that blocks a lot of inbound traffic this fills the Security log quickly. Size the Security log accordingly (LOG-SIZESEC).', S,
    targets=[aud('{0CCE9226' + G, 'Filtering Platform Connection', 2)], admin=True,
    basis='VERIFIED: Audit Filtering Platform Connection (workstations: Failure yes; failure events are much more important than success events); subcategory GUID per Ntsecapi auditing constants', refs=[R_AUDWFP, R_AUDGUID])
chk('AV-BRUTEFORCE', 'AV', 'Defender brute-force protection not switched off', 'Medium', ['T1110', 'T1021.001'],
    'Brute-force protection detects and blocks attempts to force sign-ins and sessions (RDP, SMB) from other devices. Switching it off (4) is a step an attacker takes before guessing passwords over the network.',
    'BruteForceProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted', 'Not configured (0): the engine default applies', 'Low',
    'Repeated failed sign-ins from one address get that address blocked for a while.', E,
    targets=[mp('BruteForceProtectionConfiguredState', 1, ok=[0, 1, 2], def_=0)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP BehavioralNetworkBlocks/BruteForceProtection (0 not configured, engine default; 1 block; 2 audit; 4 off); Set-MpPreference -BruteForceProtectionConfiguredState', refs=[R_DEFCFGCSP, R_MPPREF])
chk('AV-REMOTEENC', 'AV', 'Defender remote encryption protection not switched off', 'Medium', ['T1486'],
    'Remote encryption protection detects and blocks attempts from another device to replace local files with encrypted copies over the network, which is how ransomware on one PC encrypts the shares of others.',
    'RemoteEncryptionProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted', 'Not configured (0): the engine default applies', 'Low',
    'A device that writes encrypted copies over files on this PC can be blocked from connecting for a while.', E,
    targets=[mp('RemoteEncryptionProtectionConfiguredState', 1, ok=[0, 1, 2], def_=0)], applies=DEFENDER,
    basis='VERIFIED: Defender CSP BehavioralNetworkBlocks/RemoteEncryptionProtection (0 not configured, 1 block, 2 audit, 4 off); Set-MpPreference -RemoteEncryptionProtectionConfiguredState', refs=[R_DEFCFGCSP, R_MPPREF])
NIS_PARSERS = ['DisableTlsParsing', 'DisableHttpParsing', 'DisableDnsParsing', 'DisableDnsOverTcpParsing', 'DisableSshParsing',
               'DisableRdpParsing', 'DisableFtpParsing', 'DisableSmtpParsing', 'DisableDatagramProcessing', 'DisableInboundConnectionFiltering']
chk('AV-NISPARSERS', 'AV', 'Network protection inspects every protocol it supports', 'Medium', ['T1071.001', 'T1685'],
    'Network protection and the network inspection system read TLS, HTTP, DNS, SSH, RDP, FTP and SMTP traffic and UDP datagrams. Each can be switched off on its own, which leaves that traffic unchecked while network protection still reads as on.',
    ', '.join(NIS_PARSERS) + ' all False', 'All False (inspected)', 'Low', 'Inspection costs a little network throughput.', E,
    targets=[mp(n, False, def_=False) for n in NIS_PARSERS], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference (network protection inspects TLS traffic by default; DisableDatagramProcessing, UDP inspection) and Defender CSP (each parsing setting, 0 default enabled); DisableQuicParsing and EnableDnsSinkhole are deprecated and left out', refs=[R_MPPREF, R_DEFCFGCSP])
chk('RA-RDPLOCKDISC', 'RA', 'A locked Remote Desktop session is disconnected', 'Low', ['T1021.001', 'T1563.002'],
    'When a remote session signed in with a password locks, Windows normally shows the lock screen of the remote PC, which anyone at the client can keep trying to unlock. Disconnecting the session instead ends it at the client and makes a sign-in with credentials necessary again.',
    'fDisconnectOnLockLegacy = 1', 'Not set: the remote lock screen is shown', 'Low', 'Locking a remote session disconnects it; signing in again reconnects to the same session.', S,
    targets=[reg(HK_TSPOL, 'fDisconnectOnLockLegacy', 1, eff=0)],
    applies={'minBuild': 22000, 'notFamilies': ['Home'], 'minUpdate': {'date': '2024-05-14', 'builds': [{'build': 22000, 'ubr': 2960, 'kb': 'KB5037770'}, {'build': 22621, 'ubr': 3593, 'kb': 'KB5037771'}, {'build': 22631, 'ubr': 3593, 'kb': 'KB5037771'}]}},
    basis='VERIFIED: Policy CSP RemoteDesktopServices DisconnectOnLockLegacyAuthn (fDisconnectOnLockLegacy; Windows 11 24H2, 22H2 with KB5037771 [10.0.22621.3593] and 21H2 with KB5037770 [10.0.22000.2960]); INFERENCE: 23H2 with the same update as 22H2, the two sharing their revisions (1.24.0; before, 21H2 was left out and any 23H2 counted)', refs=[R_RDSCSP])
chk('NET-NTLMV1SSO', 'NET', 'NTLMv1 derived credentials blocked for single sign-on', 'Medium', ['T1557.001', 'T1003'],
    'Even with NTLMv1 removed, credentials derived for NTLMv1 can still be used for single sign-on through MS-CHAPv2 and some legacy protocols, which gives an attacker a crackable hash. BlockNtlmv1SSO = 0 keeps that path open (audit only).',
    'BlockNtlmv1SSO absent or 1', 'Not set: enforced (1) from the October 13, 2026 update where Credential Guard is off', 'Low',
    'Apps that still use NTLMv1 single sign-on, such as MS-CHAPv2 VPNs and Wi-Fi without Credential Guard, ask for credentials or fail.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'BlockNtlmv1SSO', 1, eff=None, cmp='in', ok=[1], absentStatus='Warn', effRules=[{'minUpdate': _B2026_10, 'eff': 1}])], applies={'minBuild': 26100},
    basis='VERIFIED: KB5066470 (BlockNtlmv1SSO under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0; 0 audit, 1 enforce; a PC with the security update of October 13, 2026 or later enforces while the value is not set, one without it audits); the builds of that update from the Windows 11 release information', refs=[R_NTLM1, R_WIN11REL])
# 1.33.0: NTLM signing (CVE-2026-118737), ReFS on removable disks, and the tools malware takes from the user
chk('NET-NTLMSIGN', 'NET', 'NTLM connections of this PC offer signing', 'Medium', ['T1557.001'],
    'Since the update of November 10, 2026 Windows offers real message signing on every NTLM connection it makes, so that a sign-in passed on by an attacker in the middle (NTLM relay) can be refused. ClientAllowUnsignedNtlm = 1 switches that off again; Microsoft describes it for temporary compatibility only.',
    'ClientAllowUnsignedNtlm absent or 0', 'Not set: signing is offered', 'Low',
    'Proxies, single sign-on products and older devices whose NTLM does not follow the specification may refuse the sign-in again; they need an update from their maker.', E,
    targets=[reg(HK_LSA + r'\MSV1_0', 'ClientAllowUnsignedNtlm', None, eff=0, cmp='in', ok=[0])], applies={'minUpdate': _NTLM_2026_11},
    basis='VERIFIED: KB5135557 (ClientAllowUnsignedNtlm under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0, REG_DWORD, 0 default, 1 for temporary compatibility; no restart); the builds from the page of each update of November 10, 2026', refs=[R_NTLMSIGN, R_WIN11REL])
chk('NET-NTLMSIGNSRV', 'NET', 'Incoming NTLM connections must be signed', 'Medium', ['T1557.001', 'T1021'],
    'A PC that accepts NTLM sign-ins without signing (file sharing, remote management) can be the target of a relay: an attacker passes on the sign-in of someone else and acts in their name. With ServerRequireNtlmSign = 1 Windows refuses clients that do not sign. Microsoft announced this as the default of servers for May 2027.',
    'ServerRequireNtlmSign = 1', 'Not set (0): signed and unsigned clients are accepted', 'High',
    'Clients and devices without NTLM signing can no longer sign in to this PC. Look first at the events 4023 of the log Microsoft-Windows-NTLM/Operational, which show the clients that do not sign.', S,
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
chk('RA-RDPFILEWARN', 'RA', 'The warning before an .rdp file connects is not switched back', 'High', ['T1566.001', 'T1204.002'],
    'An .rdp file from a message can connect this PC to a server of an attacker and hand it the drives, the clipboard and the smart cards of the user. Since the update of April 14, 2026 Windows shows who made the file and leaves every such redirection off until the user allows it. RedirectionWarningDialogVersion = 1 brings the old dialog back.',
    'RedirectionWarningDialogVersion absent or not 1', 'Not set: the new dialog', 'Low',
    'Users see the new dialog and tick what a connection may use. Microsoft calls the value temporary and may remove it.', E,
    targets=[reg(HK_TSPOL + r'\Client', 'RedirectionWarningDialogVersion', None, eff=2, cmp='in', ok=[0, 2])],
    basis='VERIFIED: Understanding security warnings when opening Remote Desktop files (the key, the value name, REG_DWORD, 1 for the previous dialog, meant to be temporary); INFERENCE: any other value leaves the new dialog on',
    refs=[R_RDPWARN])
chk('RA-RDPUNSIGNED', 'RA', 'Unsigned .rdp files are blocked', 'Medium', ['T1566.001', 'T1204.002'],
    'Phishing with .rdp files needs no exploit: the user opens the file and confirms. With this policy Remote Desktop Connection refuses a file that nobody signed or whose signer Windows does not trust. Microsoft recommends it to every organization whose environment allows it.',
    'AllowUnsignedFiles = 0', 'Not set: unsigned files open after a warning', 'Medium',
    'Saved .rdp files that are not signed stop opening, also ones the user made. Connections typed into Remote Desktop Connection still work. Sign the files you hand out with rdpsign.exe.', S,
    targets=[reg(HK_TSPOL, 'AllowUnsignedFiles', 0, eff=1)],
    basis='VERIFIED: Manage RDP file security settings with Group Policy ("Allow .rdp files from unknown publishers", disabled in the configuration for high security) and TerminalServer.admx (AllowUnsignedFiles, enabled 1, disabled 0)',
    refs=[R_RDPFILEGP, R_TSCSP])
chk('PRIV-MSIREPAIR', 'PRIV', 'Repairing an installed program asks for administrator rights', 'High', ['T1548.002', 'T1068'],
    'A repair of an installed MSI package runs parts of it as SYSTEM, and any user can start one. Flaws in such packages gave users administrator rights (CVE-2025-50173 among them). Since the update of September 2024 Windows asks for administrator credentials first. DisableLUAInRepair = 1 takes that prompt away.',
    'DisableLUAInRepair absent or 0', 'Not set: Windows asks', 'Medium',
    'Programs that repair themselves for users without administrator rights show the prompt again. Microsoft offers a list of exempted products for those (SecureRepairPolicy = 2), which keeps the prompt for everything else.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer', 'DisableLUAInRepair', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: KB5043080 (the prompt, and DisableLUAInRepair = 1 to turn it off) and Unexpected UAC prompts when running MSI repair operations (CVE-2025-50173, the list of exempted products)',
    refs=[R_MSIREPAIR, 'https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/unexpected-uac-prompts-when-running-msi-repair-operations-after-installing-the-august-2025-windows-s'])
chk('NET-TDI', 'NET', 'Unregistered network transports stay blocked', 'Medium', ['T1068'],
    'A transport driver for the old TDI interface that never registered with it can be used to attack the socket driver of Windows (afd.sys). Since the update of July 14, 2026 Windows blocks such transports. AfdTdiUnknownProviderValidationLevel = 0 or 1 lets them through again.',
    'AfdTdiUnknownProviderValidationLevel absent, 2 or 3', 'Not set (2): unregistered transports are blocked and logged', 'Low',
    'Software with an old network driver, such as some VPN clients, can lose its connections. The System log names the driver in event 16003 of AFD.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Services\AFD\Parameters', 'AfdTdiUnknownProviderValidationLevel', None, eff=2, cmp='in', ok=[2, 3])], reboot=True,
    basis='VERIFIED: KB5106257 (the key, the value name, REG_DWORD; 0 ignore, 1 log only, 2 block unregistered providers, the default, 3 block all; Microsoft recommends 2 or higher); INFERENCE: the driver reads the value when Windows starts',
    refs=[R_TDI])
chk('EXEC-REMOTEICON', 'EXEC', 'Explorer does not load icons from other PCs or write outside a drop folder', 'Medium', ['T1187', 'T1204.002'],
    'A shortcut or a desktop.ini file whose icon lies on a server of an attacker makes Explorer sign in to that server as soon as the folder is shown, which hands over an NTLM response. Windows blocks such icons, since June 2026 also those of folders from the internet, and refuses file names in dropped or pasted files that lead out of the chosen folder. Two policies switch these protections off.',
    'EnableShellShortcutIconRemotePath and AllowAllCopyFGDDestinations absent or 0', 'Not set: both protections on', 'Low',
    'Shortcuts and folders on servers outside the trusted and intranet zones show standard icons and names. Adding a server you manage to Trusted Sites is the narrower way to get them back.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'EnableShellShortcutIconRemotePath', None, eff=0, cmp='in', ok=[0]),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'AllowAllCopyFGDDestinations', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: Custom folder icons or localized folder names might not appear after installing the June 2026 update (the first policy restores the earlier behaviour); WindowsExplorer.admx of Windows 11 26H2 (both value names, enabled 1, disabled 0, and what each does)',
    refs=[R_ICONS])
chk('PLAT-CLFS', 'PLAT', 'Common log files are checked before Windows reads them', 'Medium', ['T1068'],
    'The Common Log File System driver has been used again and again to get SYSTEM rights with a crafted log file, also by ransomware groups. Windows 11 now signs these files with a key of the PC and refuses one that was changed outside the driver. The policy ClfsAuthenticationChecking = 0 turns that off.',
    'ClfsAuthenticationChecking absent or 1', 'Not set: the setting of the PC, on by default', 'Low',
    'A log file moved here from another PC opens only after fsutil clfs authenticate. Whether the driver is still learning, enforcing or off is in the value Mode under Services\\CLFS\\Authentication, which only administrators can read.', E,
    targets=[reg(r'HKLM\SYSTEM\CurrentControlSet\Policies', 'ClfsAuthenticationChecking', None, eff=1, cmp='in', ok=[1])],
    applies={'minBuild': 26100, 'why': 'Windows signs its common log files on Windows 11 24H2 and later only.'},
    basis='VERIFIED: Policy CSP FileSystem ClfsAuthenticationChecking (Windows 11 24H2 and later), KB5056852 (what it protects, Mode 0 enforced, 1 learning, 2 off by an administrator, 3 off by Windows) and FileSys.admx (key and value name)',
    refs=[R_CLFS, R_FSCSP])
chk('EXEC-MSIXSS', 'EXEC', 'SmartScreen checks app packages from the internet', 'Medium', ['T1204.002', 'T1553.005'],
    'MSIX packages opened from a web page install a program with a few clicks, and signed ones have carried malware. Windows asks SmartScreen about the address of a package first. EnableMsixSmartScreenCheck = 0 leaves that out.',
    'EnableMsixSmartScreenCheck absent or 1', 'Not set: checked', 'Low', 'No package that SmartScreen knows as safe is affected.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx', 'EnableMsixSmartScreenCheck', None, eff=1, cmp='in', ok=[1])], applies={'minBuild': 26100},
    basis='VERIFIED: Policy CSP ApplicationManagement and AppxPackageManager.admx (EnableMsixSmartScreenCheck, Windows 11 24H2 and later, enabled 1 or not configured checks, 0 does not)',
    refs=[R_APPMGMTCSP])
chk('EXEC-BATCHLOCK', 'EXEC', 'A batch file cannot be changed while it runs', 'Low', ['T1059.003'],
    'The command prompt reads a batch file line by line while it runs, so another program that may write to the file can put commands into a script that runs with higher rights, after App Control has approved it. LockBatchFilesWhenInUse = 1 keeps the file locked until it ends.',
    'LockBatchFilesWhenInUse = 1', 'Off (0)', 'Low', 'Batch files that rewrite or delete themselves while they run fail.', S,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Command Processor', 'LockBatchFilesWhenInUse', 1, def_=0, eff=0)],
    applies={'minUpdate': {'date': '2026-05-26', 'builds': [{'build': 26100, 'ubr': 8328, 'kb': 'KB5083631'}, {'build': 26200, 'ubr': 8328, 'kb': 'KB5083631'}, {'build': 26300, 'ubr': 0}, {'build': 28000, 'ubr': 2179, 'kb': 'KB5089570'}]}},
    basis='VERIFIED: KB5083631 (April 30, 2026) and KB5089570 (May 26, 2026, Windows 11 26H1): the key, the value name, DWORD 0 disabled, 1 enabled; the value is there as 0 on Windows 11 26H2',
    refs=[R_BATCHLOCK, 'https://support.microsoft.com/help/5089570'])
chk('NET-NTLMLOG', 'NET', 'Windows logs who still uses NTLM', 'Low', ['T1557.001'],
    'From Windows 11 24H2 on Windows writes an event for each NTLM sign-in with the program, the account and the reason Kerberos was not used. That list is what NTLM can be switched off with later, and it shows a relay or a hash in use. LogEnhancedAuditEvents = 0 stops it.',
    'LogEnhancedAuditEvents absent or 1', 'Not set: logged', 'Low', 'Events only, in the log Microsoft-Windows-NTLM/Operational.', E,
    targets=[reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters', 'LogEnhancedAuditEvents', None, eff=1, cmp='in', ok=[1])], applies={'minBuild': 26100},
    basis='VERIFIED: Overview of NTLM auditing enhancements in Windows 11, version 24H2 (on by default) and Ntlm.admx (key, value name, enabled 1, disabled 0)',
    refs=['https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025'])
chk('NET-IPPCERT', 'NET', 'IPP printers must show a valid certificate', 'Low', ['T1557'],
    'Printing over IPPS encrypts the connection, but unless told otherwise Windows accepts any certificate, so a PC in between can pose as the printer and read what is printed.',
    'SecurityFlagsBlockUnknownCA, BlockCertWrongUsage, BlockCertCNInvalid and BlockCertDateInvalid = 1', 'Not set: certificate errors are ignored', 'High',
    'Printers with a certificate they signed themselves, which is most of them, stop printing over IPPS until they get one this PC trusts.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP', n, 1, eff=0) for n in
             ('SecurityFlagsBlockUnknownCA', 'SecurityFlagsBlockCertWrongUsage', 'SecurityFlagsBlockCertCNInvalid', 'SecurityFlagsBlockCertDateInvalid')],
    applies={'minBuild': 26100},
    basis='VERIFIED: Policy CSP Printers ConfigureIppTlsCertificatePolicy (Windows 11 24H2 and later) and Printing.admx (the four value names, each 1 to block, 0 not to)',
    refs=[R_PRINTERSCSP])
chk('PLAT-WINRETRUST', 'PLAT', 'BitLocker does not open the drive for the recovery environment', 'Medium', ['T1006', 'T1200'],
    'With a TPM-only protector the Windows recovery environment opens the encrypted drive without the recovery key. A person with the PC in hand can use a flaw in that environment to reach the files, as CVE-2026-45585 showed in 2026. DisableWinRETrust = 1 makes every such access ask for the recovery key.',
    'DisableWinRETrust = 1', 'Not set: the recovery environment is trusted', 'High',
    'Startup Repair, Quick Machine Recovery, Reset this PC and a remote wipe stop at the prompt for the BitLocker recovery key. Keep that key at hand before you turn this on. A startup PIN (PLAT-BLPIN) covers the same flaw.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\FVE', 'DisableWinRETrust', 1, eff=0)],
    basis='VERIFIED: VolumeEncryption.admx of Windows 11 26H2 (DisableWinRETrust, enabled 1, what it stops, and that it counts only with BitLocker or device encryption on; Windows 8.1 and later) and MSRC, CVE-2026-45585',
    refs=[R_WINRECVE, R_BITLOCKER])
chk('UPD-PAUSED', 'UPD', 'Updates are not paused', 'Medium', ['T1190'],
    'While updates are paused, fixes for flaws that are being used right now do not arrive. A pause is one click in Settings, can be renewed, and is easily forgotten; malware and tuning scripts set it too.',
    'No pause in effect', 'Not paused', 'None', 'Read-only. Resume updates in Settings, Windows Update.', N,
    eval_='Test-PlUpdatePause',
    basis='VERIFIED: Configure Windows Update client policies (PausedQualityStatus and PausedFeatureStatus: 0 not paused, 1 paused, 2 resumed by itself); INFERENCE: a pause made in Settings ends at PauseUpdatesExpiryTime under WindowsUpdate\\UX\\Settings, a value name of the Windows Update programs',
    refs=[R_WUFB])
# 1.21.0: Windows 11 group 1 (docs/REVIEW.md, 1.21.0)
chk('AV-THREATACTIONS', 'AV', 'Defender default threat actions do not let threats through', 'High', ['T1685'],
    'Defender acts on what it finds by severity. Setting a severity, or one threat, to Allow (6), NoAction (9) or None (11) means Defender finds the malware and leaves it running: a quiet way to switch protection off that the Defender status still shows as on.',
    'No severity set to Allow, NoAction or None; per-threat overrides reviewed', 'Not set (0): the action the security intelligence gives', 'None',
    'Read-only. Remove the overrides with Set-MpPreference or at their source (Group Policy, Intune).', N,
    eval_='Test-PlThreatActions', applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference ThreatAction values (0 default, 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block, 11 None; 6 and 11 cannot be set while Tamper Protection is on); Policy CSP Defender ThreatSeverityDefaultAction', refs=[R_MPPREF, R_DEFCSP])
chk('CRED-RESTRICTDELEG', 'CRED', 'Credentials not handed to remote servers (Restricted Admin or Remote Credential Guard required)', 'Medium', ['T1003.001', 'T1550.002', 'T1021.001'],
    'A plain Remote Desktop connection hands the reusable password and tickets to the server, so a compromised server collects the credentials of every administrator who connects. The policy makes connections use Restricted Admin or Remote Credential Guard, which keep them on this PC.',
    'Restrict delegation of credentials to remote servers enabled (RestrictedRemoteAdministration = 1)', 'Not configured: neither mode is enforced', 'Medium',
    'Connections to servers that support neither mode fail, and with Restricted Admin the session reaches network resources as the server, not as the user.', N,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'RestrictedRemoteAdministration', 1, eff=0, readonly=True)], applies=NOTHOME,
    basis='VERIFIED: Policy CSP ADMX_CredSsp RestrictedRemoteAdministration (CredentialsDelegation key; not configured: not enforced). Read-only: the value that holds the mode (Restricted Admin, Remote Credential Guard, either) is not documented by Microsoft, so Palisade does not write half a policy',
    refs=[R_CREDSSPCSP, R_RCG])
chk('NET-KERBARMOR', 'NET', 'Kerberos client asks for claims, compound authentication and armoring', 'Low', ['T1558', 'T1557'],
    'Kerberos armoring (FAST) wraps the sign-in exchange in a protected channel, which hides it from offline password guessing (AS-REP roasting) and lets domain controllers send signed errors. Clients ask for it only when this policy is on.',
    'EnableCbacAndArmor = 1', 'Not configured: the client asks for neither', 'Low',
    'Nothing changes with domains that do not support it; domain controllers that do support it start armoring this PC\'s requests.', S,
    targets=[reg(HK_POL_SYS + r'\Kerberos\Parameters', 'EnableCbacAndArmor', 1, eff=0)], applies=DOMAIN,
    basis='VERIFIED: Policy CSP Kerberos KerberosClientSupportsClaimsCompoundArmor (EnableCbacAndArmor under Policies\\System\\Kerberos\\Parameters; disabled or not configured: the client does not request claims or armor). INFERENCE: the enabled value is DWORD 1, as in every other ADMX of that key',
    refs=[R_KERBCSP])
chk('PLAT-SECSVC', 'PLAT', 'Configured VBS security services are running', 'Medium', ['T1068', 'T1014', 'T1542'],
    'A service of virtualization-based security that is configured but not running (System Guard Secure Launch, SMM firmware measurement, kernel-mode stack protection, hypervisor-enforced paging translation) protects nothing, and the policy that asked for it still reads as compliant. Firmware, missing hardware support or an incompatible driver are the usual reasons.',
    'Every service from 3 to 7 in SecurityServicesConfigured is also in SecurityServicesRunning (Credential Guard and memory integrity have checks of their own)', 'None configured on most PCs', 'None',
    'Read-only. Windows Security > Device security > Core isolation, and the System Information page (msinfo32), say why a service is not running.', N,
    eval_='Test-PlSecurityServices',
    basis='VERIFIED: Enable memory integrity (Win32_DeviceGuard SecurityServicesConfigured and SecurityServicesRunning: 1 Credential Guard, 2 memory integrity, 3 System Guard Secure Launch, 4 SMM firmware measurement, 5 kernel-mode hardware-enforced stack protection, 6 the same in audit mode, 7 hypervisor-enforced paging translation)',
    refs=[R_HVCI, R_SYSGUARD])
WSL_POL = r'HKLM\SOFTWARE\Policies\WSL'
NO_WSLSTORE = 'WSL from the Microsoft Store is not installed on this PC; the WSL that is part of Windows does not read these policies.'
chk('EXEC-WSLKERNEL', 'EXEC', 'WSL users cannot load their own kernel or debug the WSL virtual machine', 'Low', ['T1202', 'T1564.006'],
    'WSL 2 runs a Linux kernel in a virtual machine. A user who can name their own kernel or kernel command line in .wslconfig, or open the debug shell, can run code beside every Linux distribution with nothing on the Windows side seeing it.',
    'AllowKernelUserSetting, AllowKernelCommandLineUserSetting, AllowKernelDebugUserSetting and AllowDebugShell = 0', 'Not configured: allowed', 'Low',
    'Users cannot use a custom kernel or kernel options from .wslconfig or the WSL debug shell. The settings apply to WSL from the Microsoft Store only.', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowKernelUserSetting', 'AllowKernelCommandLineUserSetting', 'AllowKernelDebugUserSetting', 'AllowDebugShell')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX (HKLM\\SOFTWARE\\Policies\\WSL, DWORD 1 allowed, 0 disabled) and Intune settings for WSL (Microsoft recommends Disabled; applies only to Store WSL). INFERENCE: not configured is allowed, as WSL behaves without the policy; Store WSL is found by Program Files\\WSL\\wsl.exe or its package',
    refs=[R_WSLPOL, R_WSLADMX])
chk('EXEC-WSLLEGACY', 'EXEC', 'Only WSL from the Microsoft Store runs, and only WSL 2', 'Low', ['T1202', 'T1564.006'],
    'WSL 1 runs Linux programs as Windows processes through a translation layer, which security tools see less well than the virtual machine of WSL 2. The WSL that is part of Windows reads none of the WSL policies, so it ignores the other locks.',
    'AllowWSL1 = 0, AllowInboxWSL = 0', 'Not configured: both allowed', 'Low',
    'Distributions set to WSL 1 do not start until they are converted with wsl --set-version <name> 2. The WSL that is part of Windows does not start; WSL from the Microsoft Store does.', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowWSL1', 'AllowInboxWSL')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL1 and AllowInboxWSL, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled; read by WSL from the Store only). INFERENCE: not configured is allowed, as WSL behaves without the policy',
    refs=[R_WSLPOL, R_WSLADMX])
chk('EXEC-WSLCONFIG', 'EXEC', 'WSL users cannot change the networking, firewall, nesting or system distribution of WSL', 'Low', ['T1202', 'T1564.006'],
    'In .wslconfig a user can change how WSL reaches the network, turn the Hyper-V firewall for WSL off, run virtual machines inside WSL, or replace the system distribution that WSL runs beside each Linux distribution.',
    'AllowNetworkingModeUserSetting, AllowFirewallUserSetting, AllowNestedVirtualization and AllowSystemDistroUserSetting = 0', 'Not configured: allowed', 'Low',
    'WSL ignores these .wslconfig settings: it keeps its default networking, firewall and system distribution, and nothing can run virtual machines inside WSL (Docker or Android emulators that need it).', S,
    targets=[reg(WSL_POL, n, 0, eff=1) for n in ('AllowNetworkingModeUserSetting', 'AllowFirewallUserSetting', 'AllowNestedVirtualization', 'AllowSystemDistroUserSetting')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (the four user-setting policies, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled). INFERENCE: not configured is allowed',
    refs=[R_WSLPOL, R_WSLADMX])
chk('EXEC-SANDBOXVGPU', 'EXEC', 'Windows Sandbox does not share the graphics card', 'Low', ['T1611'],
    'With virtualized GPU the sandbox renders through the GPU driver of the host, which is code running on the host that the sandbox can reach. Without it the sandbox renders in software and cannot touch the host GPU.',
    'AllowVGPU = 0', 'Not configured: allowed (1)', 'Low', 'Graphics in Windows Sandbox are slower; 3D programs may not run in it.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Sandbox', 'AllowVGPU', 0, eff=1)], applies={'notFamilies': ['Home'], 'minBuild': 22000},
    basis='VERIFIED: Policy CSP WindowsSandbox AllowVGPU (0 not allowed, 1 allowed, default 1; Pro, Enterprise, Education; Windows 11 21H2 and later)', refs=[R_SANDBOXCSP])
chk('NET-RPCEPAUTH', 'NET', 'RPC clients authenticate to the endpoint mapper', 'Low', ['T1046'],
    'Without it, RPC clients query the endpoint mapper anonymously even when the call carries credentials, which leaves room for anonymous RPC interface discovery.',
    'EnableAuthEpResolution = 1', 'Disabled', 'Low', 'Windows NT4 endpoint mappers cannot handle it. Restart required.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc', 'EnableAuthEpResolution', 1, eff=0)], reboot=True,
    basis='VERIFIED: Policy CSP RemoteProcedureCall RPCEndpointMapperClientAuthentication (key, value, default disabled, restart)', refs=[R_RPCCSP])
R_SVCGUIDE = 'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'
chk('NET-SSDP', 'NET', 'SSDP Discovery and UPnP Device Host off', 'Low', ['T1046', 'T1210'],
    'SSDP Discovery listens on UDP port 1900 for devices that announce themselves on the local network, and UPnP Device Host lets the PC host such devices. Most PCs need neither, and Microsoft rates both safe to disable.',
    'SSDPSRV and upnphost Disabled', 'Manual: started when a program asks', 'Low',
    'The PC no longer finds UPnP and DLNA devices on the network itself, such as media renderers and some network printers and cameras, and cannot host UPnP devices.', S,
    targets=[svc('SSDPSRV', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual'), svc('upnphost', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Manual')],
    basis='VERIFIED: Microsoft guidance on disabling system services (SSDPSRV and upnphost: Manual, OK to disable; Windows Server 2016 with Desktop Experience, and the default from Windows Server 2019)', refs=[R_SVCGUIDE])
chk('NET-TEREDO', 'NET', 'Teredo tunnelling off', 'Low', ['T1572'],
    'Teredo carries IPv6 inside UDP over IPv4, through NAT, so a PC behind a router can be reached over IPv6 from the internet past a network firewall that does not look inside the tunnel.',
    'Teredo_State = Disabled', 'Not set: Teredo in its default state (client, where no domain controller is reachable)', 'Low',
    'IPv6 over Teredo stops; a PC with native IPv6, or none, is not affected. Peer-to-peer programs and games that relied on Teredo may connect less well.', S,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition', 'Teredo_State', 'Disabled', type='String', eff='Default')],
    basis='VERIFIED: TCPIP.admx of Windows (policy Teredo_State, key Software\\Policies\\Microsoft\\Windows\\TCPIP\\v6Transition, string Default, Disabled, Client or Enterprise Client) and Policy CSP ADMX_TCPIP', refs=['https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-tcpip'])
chk('CRED-NETCREDS', 'CRED', 'Credential Manager does not store network passwords', 'Medium', ['T1555.004'],
    'Passwords saved in Credential Manager for shares, websites and Microsoft accounts can be read back by malware running as the user.',
    'DisableDomainCreds = 1', 'Disabled', 'Medium',
    'Scheduled tasks that run with a stored password and some backup tools can stop working (reported by CIS). Restart required.', N,
    targets=[reg(HK_LSA, 'DisableDomainCreds', 1, eff=0)], reboot=True,
    basis='VERIFIED: Network access: Do not allow storage of passwords and credentials for network authentication (effective default Disabled)', refs=[R_DOMAINCREDS])
chk('ACCT-SECQUESTIONS', 'ACCT', 'Local accounts cannot use security questions', 'Low', ['T1078.003'],
    'Security question answers are often guessable or found online, and they reset a local account password at the sign-in screen without the old password.',
    'NoLocalPasswordResetQuestions = 1', 'Security questions allowed', 'Low',
    'A Microsoft Q&A report links this policy to an error in Windows setup (OOBE) on sysprepped images; set it back to Default before running sysprep.', S,
    targets=[reg(HK_SYSPOL, 'NoLocalPasswordResetQuestions', 1, eff=0)], applies={'minBuild': 18362},
    basis='VERIFIED: Policy CSP ADMX_CredUI NoLocalPasswordResetQuestions (Windows 10 1903 and later)', refs=[R_CREDUI])
chk('ACCT-NETSELECTUI', 'ACCT', 'Network selection hidden on the sign-in screen', 'Low', ['T1557', 'T1200'],
    'At the lock screen anyone can connect the PC to a different Wi-Fi network, for example one the attacker controls, without signing in.',
    'DontDisplayNetworkSelectionUI = 1', 'Network icon shown', 'Low', 'Users connect to Wi-Fi after signing in.', S,
    targets=[reg(HK_SYSPOL, 'DontDisplayNetworkSelectionUI', 1, eff=0)],
    basis='VERIFIED: Policy CSP WindowsLogon DontDisplayNetworkSelectionUI', refs=[R_WINLOGONCSP])
chk('DATA-CLIPSYNC', 'DATA', 'Clipboard sync across devices off', 'Low', ['T1115'],
    'Cloud clipboard copies whatever is copied, passwords and keys included, to Microsoft\'s cloud and to the user\'s other signed-in devices.',
    'AllowCrossDeviceClipboard = 0', 'Allowed (users opt in under Settings > System > Clipboard)', 'Low', 'Users who rely on it lose clipboard sync to their other devices.', S,
    targets=[reg(HK_SYSPOL, 'AllowCrossDeviceClipboard', 0, eff=1)], toggle='Clipboard sync across devices off', applies={'minBuild': 17763},
    basis='VERIFIED: Policy CSP Privacy AllowCrossDeviceClipboard (registry mapping, default allowed; Windows 10 1809 and later)', refs=[R_PRIVACYCSP])
chk('FW-PUBLICSHIELD', 'FW', 'Public networks block all inbound connections (shields up)', 'Medium', ['T1021', 'T1210', 'T1046'],
    'On hotel, airport and cafe networks every inbound allow rule is a service other people on that network can reach. Ignoring the rules on the Public profile closes all of them while leaving home and work networks alone.',
    'Public profile AllowInboundRules = False', 'True (inbound allow rules apply)', 'Medium',
    'On networks marked Public, nothing can connect in: Remote Desktop, file sharing, casting and local servers stop accepting connections.', N,
    targets=[fw('Public', 'AllowInboundRules', 'False', cmp='in', ok=['False'])], applies=WINFW, toggle='Block all inbound connections on public networks',
    basis='VERIFIED: Set-NetFirewallProfile AllowInboundRules (False ignores firewall rules)', refs=[R_FWPROFILE, R_FW])
chk('PLAT-BLPIN', 'PLAT', 'BitLocker asks for a PIN before Windows starts (TPM+PIN)', 'Medium', ['T1006', 'T1200'],
    'With a TPM-only protector the disk unlocks by itself at power-on, so a stolen laptop is exposed to DMA, bus sniffing and memory attacks against a running or sleeping system. A startup PIN keeps the key locked until the user types it. It also holds against the way through the recovery environment that was made public in 2026 (CVE-2026-45585), which opened TPM-only drives.',
    'OS drive has a TPM And PIN (or TPM And PIN And Startup Key) protector', 'TPM only', 'None',
    'Read-only. A PIN is typed at every start, which also holds unattended restarts; allow it with the "Require additional authentication at startup" policy, then run manage-bde -protectors -add C: -TPMAndPIN.', N,
    eval_='Test-PlBitLockerPin', admin=True,
    basis='VERIFIED: BitLocker countermeasures (preboot authentication) and Win32_EncryptableVolume GetKeyProtectors (types 4 and 6); MSRC, CVE-2026-45585 (TPM+PIN is not affected)', refs=[R_BLCOUNTER, R_BLKEYPROT, R_WINRECVE])
R_AMTSA = 'https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00075.html'
R_AMTGUIDE = 'https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf'
chk('PLAT-AMT', 'PLAT', 'Intel AMT local management service (LMS) off', 'Medium', ['T1068', 'T1219', 'T1542.002'],
    'Intel AMT on vPro PCs is a remote management channel in the firmware that works below Windows, out of sight of antivirus and Windows logging. LMS lets programs on the PC reach it; through LMS the flaws of INTEL-SA-00075 let a local user without rights provision AMT features and gain privileges through them. Intel tells owners to unprovision AMT, then disable LMS and confirm that nothing listens on the AMT ports.',
    'LMS Disabled and stopped, nothing listening on the Intel AMT ports (16992 to 16995, 623, 664); AMT unprovisioned first where it is provisioned',
    'Installed with the Intel Management Engine software: Automatic, running', 'Low',
    'Programs on this PC that manage AMT through LMS stop working, such as Intel SCS (ACUConfig) and vPro management agents. Unprovision a provisioned AMT before applying this: the unprovisioning tools need LMS. An Intel software or driver update can install or enable LMS again.', S,
    targets=[svc('LMS', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Automatic')], runtimeFn='Get-PlAmtRuntime',
    applies={'requiresFn': 'Test-PlIntelAmtPresent', 'requiresText': 'This PC has no Intel Management Engine Interface device, no LMS service and nothing listening on the Intel AMT ports, so Windows cannot reach Intel AMT here (AMD PCs, virtual machines, Intel PCs without the Management Engine software).'},
    basis='VERIFIED: Intel INTEL-SA-00075 mitigation guide (unprovision first, then sc config LMS start=disabled; LMS listens on 16992 to 16995, 623 and 664 and passes the traffic to the firmware through the MEI driver; confirm with netstat that nothing listens on those ports; reinstalling the Intel software can bring LMS back); INFERENCE: LMS installed as Automatic, and the device name Intel(R) Management Engine Interface',
    refs=[R_AMTSA, R_AMTGUIDE])
chk('EXEC-WMIC', 'EXEC', 'WMIC command-line tool removed', 'Low', ['T1047'],
    'wmic.exe starts processes, queries and changes the system locally and on other PCs, and is one of the most used built-in tools in intrusions. Microsoft has deprecated it and removed it from current Windows 11.',
    'WMIC capability not installed', 'Part of Windows 10 and of Windows 11 21H2; a feature on demand on 22H2 (installed) and 23H2 and 24H2 (not installed by default); removed on the upgrade to 25H2, and from 24H2 and 25H2 with the update of August 2026', 'Low',
    'Scripts and management tools that call wmic.exe fail; PowerShell (Get-CimInstance) does the same work.', N,
    targets=[feat('WMIC~~~~')], admin=True,
    applies={'minBuild': 22621, 'why': 'On this release wmic.exe is part of Windows and cannot be removed; block it with App Control or AppLocker, or watch for it with process auditing (LOG-AUD-TRACKING and LOG-CMDLINE).'},
    basis='VERIFIED: Windows deprecated features list (WMIC deprecated, removed and no longer offered as a feature on demand on Windows 11 24H2 and later); WMIC removal from Windows (support.microsoft.com, September 2025: a feature on demand from 22H2, disabled by default from 23H2, removed on the upgrade to 25H2 and with the August 2026 update); INFERENCE: capability name',
    refs=['https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features',
          'https://support.microsoft.com/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows'])
chk('EXEC-VBSCRIPT', 'EXEC', 'VBScript feature on demand removed', 'Medium', ['T1059.005', 'T1204.002'],
    'VBScript (vbscript.dll) runs .vbs droppers and legacy web and HTA content. Since Windows 11 24H2 it is an optional feature on demand that Microsoft is phasing out.',
    'VBSCRIPT capability not installed', 'Installed (Phase 1, until around 2027)', 'Medium',
    'Installers with VBScript custom actions, .vbs logon scripts and Office VBA projects that reference VBScript can fail. Adding it back downloads it from Windows Update.', N,
    targets=[feat('VBSCRIPT~~~~')], admin=True,
    applies={'minBuild': 26100, 'why': 'On this release VBScript is part of Windows and cannot be removed; block wscript.exe and cscript.exe with App Control or AppLocker, or watch for them with process auditing (LOG-AUD-TRACKING and LOG-CMDLINE).'},
    basis='VERIFIED: VBScript deprecation timelines (feature on demand, pre-installed and on by default in every Windows 11 24H2, off by default around 2027, then removed; custom action and VBA impact) and Remove-WindowsCapability; INFERENCE: before 24H2 VBScript is part of Windows (the deprecation notice of October 2023 says it becomes a feature on demand in future releases)',
    refs=[R_VBSDEP, R_CAPREMOVE])

chk('UPD-EOLSOFT', 'UPD', 'No installed software past its end of support', 'Medium', ['T1203', 'T1190'],
    'Software that its publisher no longer patches keeps every flaw found after that day: a browser plug-in, a runtime, an Office suite or a retired Store app. Removing it, or moving to a supported version, closes them all at once.',
    'No findings', 'n/a', 'None',
    'Read-only. The Running & Persistence tab lists each product with the day its updates ended. A Store app can be removed there; a program is uninstalled in Windows Settings.', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='VERIFIED: end-of-support dates from the publisher pages listed in docs/RESEARCH-1.5.md (Microsoft .NET and Office, Adobe Flash Player, Silverlight, CISA TA16-105A for QuickTime, the Windows deprecated features list); INFERENCE: the names installed programs and packages carry',
    refs=['https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core', 'https://support.microsoft.com/KB/5002369',
          'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features', 'https://us-cert.cisa.gov/ncas/alerts/TA16-105A'])
chk('EXEC-STOREAPPS', 'EXEC', 'Store apps come from the Store, Windows or a known publisher', 'Medium', ['T1204.002', 'T1553.002'],
    'An app package can be installed from outside the Microsoft Store when it is signed, and registered from a plain folder in developer mode. Signed packages offered on look-alike download pages have been used to install loaders and ransomware.',
    'No findings', 'n/a', 'None',
    'Read-only. The Running & Persistence tab lists every package with how it was signed; an app can be removed there (this cannot be undone from the journal).', N,
    eval_='Test-PlInventoryFinding', stage='Post',
    basis='INFERENCE: the signature kind Windows records for a package (Store, System, Enterprise, Developer, None) and developer-mode registration as the signal; the reported abuse of signed packages offered outside the Store is described by Microsoft Threat Intelligence (December 2023), not read again for this version')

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

chk('NET-SMBSPN', 'NET', 'SMB server checks the name clients authenticate to (SPN validation)', 'Low', ['T1557.001'],
    'An SMB relay forwards the authentication a client sent to another server. When this PC checks the service name inside that authentication against its own names, a session relayed from elsewhere is refused.',
    'SMBServerNameHardeningLevel = 1 (when the client provides one) or 2 (required)', 'Off (0)', 'Low',
    'Clients that reach this PC under a name it does not know (an alias or a DNS name of a load balancer) are refused; level 2 also refuses clients that send no name.', S,
    targets=[reg(HK_LMS, 'SMBServerNameHardeningLevel', 1, eff=0, cmp='ge')],
    basis='VERIFIED: security policy reference "Microsoft network server: Server SPN target name validation level"; INFERENCE: CIS Windows 10 22H2 2.3.9.5 and DISA STIG as transcribed by HardeningKitty',
    refs=[R_SECOPT + 'microsoft-network-server-server-spn-target-name-validation-level', R_CIS10])
chk('NET-NULLPIPES', 'NET', 'No named pipes open to anonymous users', 'Medium', ['T1135', 'T1087.001', 'T1210'],
    'Each pipe named here can be opened over SMB without signing in, which gives anonymous callers a way into the service behind it. A Windows 10 or 11 workstation lists none.',
    'NullSessionPipes empty', 'Empty', 'Low', 'A program that relies on anonymous access to its pipe (rare on a workstation) is refused.', E,
    targets=[reg(HK_LMS, 'NullSessionPipes', None, type='MultiString', cmp='empty')],
    basis='VERIFIED: security policy reference "Network access: Named Pipes that can be accessed anonymously"; INFERENCE: empty on Windows 10 22H2 Pro (seen on the test PC)',
    refs=[R_SECOPT + 'network-access-named-pipes-that-can-be-accessed-anonymously', R_CIS10])
chk('NET-FORCEGUEST', 'NET', 'Network logons with local accounts keep their identity (Classic model)', 'Medium', ['T1078.001', 'T1021.002'],
    'With "Guest only" every network logon with a local account is mapped to the Guest account. Permissions can then no longer tell users apart, and whatever Guest may read is open to every caller.',
    'ForceGuest = 0 (Classic: local users authenticate as themselves)', 'Classic (0)', 'Low', 'No expected breakage: Classic is the Windows default.', E,
    targets=[reg(HK_LSA, 'ForceGuest', 0, eff=0)],
    basis='VERIFIED: security policy reference "Network access: Sharing and security model for local accounts"; INFERENCE: CIS Windows 10 22H2 2.3.10.12',
    refs=[R_SECOPT + 'network-access-sharing-and-security-model-for-local-accounts', R_CIS10])
chk('CRED-PKU2U', 'CRED', 'PKU2U does not accept online identities', 'Low', ['T1550', 'T1021'],
    'PKU2U lets another PC authenticate to this one with an online identity instead of an account this PC or its domain knows. Turning it off removes that path where nothing uses it.',
    'AllowOnlineID = 0', 'Not configured (allowed)', 'Medium',
    'Microsoft recommends leaving it on where Microsoft Entra ID is used: connections to Entra-joined PCs (Remote Desktop included) and failover clustering stop working. PCs only in a domain or a workgroup notice nothing.', S,
    targets=[reg(HK_LSA + r'\pku2u', 'AllowOnlineID', 0, eff=1)],
    basis='VERIFIED: security policy reference "Network security: Allow PKU2U authentication requests to this computer to use online identities" (on by default on clients from Windows 10 1607); INFERENCE: DISA Windows 10 STIG V-63767 and CIS 2.3.11.3',
    refs=[R_SECOPT + 'network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities', R_STIG10])
chk('ACCT-CAD', 'ACCT', 'Ctrl+Alt+Del required before signing in', 'Low', ['T1056.002'],
    'Ctrl+Alt+Del is a secure attention sequence: only Windows receives it. A program that draws a fake sign-in screen to collect passwords cannot answer it, so users who always press it first reach the real one.',
    'DisableCAD = 0 (policy)', 'Not set by policy: the Winlogon value decides, which does not require it outside a domain', 'Low', 'Everyone presses Ctrl+Alt+Del before signing in; on a tablet without a keyboard, Windows key + Power does the same.', S,
    targets=[reg(HK_POL_SYS, 'DisableCAD', 0, absentStatus='Fail')],
    basis='VERIFIED: security policy reference "Interactive logon: Do not require CTRL+ALT+DEL" (1 not required, 0 required); INFERENCE: with no policy value Windows reads Winlogon\\DisableCAD (1 on the Windows 10 22H2 test PC, outside a domain); DISA Windows 10 STIG and CIS 2.3.7.1',
    refs=[R_SECOPT + 'interactive-logon-do-not-require-ctrl-alt-del', R_CIS10])
chk('LOG-PSTRANSCRIPT', 'LOG', 'PowerShell transcription on', 'Low', ['T1059.001'],
    'A transcript records each PowerShell session as it ran: the commands typed or sent and what they printed, including sessions started by scripts and remote sessions. Script block logging records the code; the transcript also records its output.',
    'EnableTranscripting = 1', 'Off', 'Low',
    'Every PowerShell session writes a text file, into the Documents folder of the user unless an output directory is set; the files grow over time and hold whatever was typed, including secrets typed at a prompt. With Controlled folder access on (AV-CFA), Defender blocks those writes to Documents and keeps no transcript, so set an output directory outside the protected folders first; for that reason no profile turns it on.', N,
    targets=[reg(HK_PSPOL + r'\Transcription', 'EnableTranscripting', 1, eff=0)],
    basis='VERIFIED: about_Group_Policy_Settings (Turn on PowerShell Transcription); VERIFIED on the Windows 10 22H2 test PC: with Controlled folder access on and no output directory, powershell.exe wrote no transcript and Defender logged event 1123 for Documents, while with an output directory under C:\\Windows\\Temp the transcript was written; INFERENCE: DISA Windows 10 STIG WN10-CC-000327 (V-252896) and CIS 18.10.86.2',
    refs=[R_PSGP, R_PSLOG, R_STIG10])
chk('AV-EMAILSCAN', 'AV', 'Defender scans mailbox files', 'Low', ['T1566.001'],
    'With e-mail scanning on, scheduled and on-demand scans look inside mail files (DBX, MBX and MIME), so a malicious attachment kept in one is found before someone opens it. The mail stores of current mail clients are not covered; the DISA STIG requires it.',
    'DisableEmailScanning = False', 'Off (True)', 'Low', 'Scheduled and on-demand scans take longer where such mail files are kept.', S,
    targets=[mp('DisableEmailScanning', False, def_=True)], applies=DEFENDER,
    basis='VERIFIED: Set-MpPreference reference (DisableEmailScanning); Configure scanning options (DBX, MBX and MIME files; PST only from old Outlook, not remediated); INFERENCE: DISA Microsoft Defender Antivirus STIG V-75239 and CIS 18.10.42.13.3',
    refs=[R_MPPREF, 'https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus', R_STIG10])
chk('NET-RRAS', 'NET', 'Routing and Remote Access service disabled', 'Medium', ['T1090', 'T1133'],
    'Routing and Remote Access turns the PC into a router or a dial-in and VPN server. Turned on by an attacker, it routes traffic between networks through the PC. A workstation does not need it.',
    'RemoteAccess Disabled', 'Disabled', 'Low', 'Only a PC that someone set up as a VPN or dial-in server or as a LAN router stops doing so. Internet Connection Sharing is a different service.', E,
    targets=[svc('RemoteAccess', 'Disabled', 'Stopped', okStart=['Disabled'], defStart='Disabled')], admin=True,
    basis='VERIFIED: Microsoft guidance on system services (RemoteAccess, start type Disabled by default); INFERENCE: CIS Windows 10 22H2 5.26; Disabled on Windows 10 22H2 (seen on the test PC)',
    refs=['https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server', R_CIS10])
chk('EXEC-IE11', 'EXEC', 'Internet Explorer 11 disabled as a standalone browser', 'Medium', ['T1189', 'T1203'],
    'Internet Explorer 11 gets security fixes only where Windows still supports it, and its engine is a frequent target of drive-by exploits. On the LTSC and LTSB editions the app still opens; on the others Microsoft disabled it in February 2023, and the policy keeps it disabled. Sites that need it keep working in Microsoft Edge IE mode.',
    'Policy "Disable Internet Explorer 11 as a standalone browser" on (NotifyDisableIEOptions set)', 'Not configured', 'Low',
    'Starting iexplore.exe opens Microsoft Edge instead; with notification on, users are told why. IE mode in Edge is not affected.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Main', 'NotifyDisableIEOptions', 1, cmp='in', ok=[0, 1, 2], absentStatus='Fail')],
    applies={'minBuild': 18363, 'maxBuild': 19045, 'why': 'The policy came with the updates of early 2021 for Windows 10 1909 and later; Windows 11 has no Internet Explorer 11 app.'},
    basis='VERIFIED: inetres.admx on Windows 10 22H2 (the policy writes only NotifyDisableIEOptions 0, 1 or 2); Disable Internet Explorer 11 (Windows 10 1909 and later, with Microsoft Edge); retirement FAQ (LTSC and LTSB editions keep the app); INFERENCE: CIS 18.10.34.1',
    refs=['https://learn.microsoft.com/en-us/deployedge/edge-ie-disable-ie11', R_IEFAQ, R_CIS10])
chk('EXEC-EXPLORERPROT', 'EXEC', 'File Explorer keeps DEP, heap termination and shell protocol protected mode', 'Medium', ['T1203', 'T1204.002'],
    'Three policies turn off protections of File Explorer: Data Execution Prevention, the end of Explorer when its heap is corrupted, and the protected mode of the shell protocol, which limits what a link opened from a web page or document can start. Each makes a crafted file, folder or link easier to exploit.',
    'NoDataExecutionPrevention = 0, NoHeapTerminationOnCorruption = 0, PreXPSP2ShellProtocolBehavior = 0', 'Not configured (all protections on)', 'None',
    'No expected breakage: these are the Windows defaults. Old shell extensions that crash Explorer keep crashing it instead of running on.', E,
    targets=[reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoDataExecutionPrevention', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoHeapTerminationOnCorruption', 0, eff=0),
             reg(r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'PreXPSP2ShellProtocolBehavior', 0, eff=0)],
    basis='VERIFIED: Policy CSP FileExplorer (TurnOffDataExecutionPreventionForExplorer, TurnOffHeapTerminationOnCorruption); INFERENCE: CIS 18.10.28.2 to 18.10.28.4 and DISA Windows 10 STIG',
    refs=[R_FECSP, R_CIS10])
chk('CRED-RESTRICTEDADMIN', 'CRED', 'Remote Desktop does not accept logons that need no password (Restricted Admin)', 'High', ['T1550.002', 'T1021.001'],
    'DisableRestrictedAdmin = 0, or the policy "Remote host allows delegation of non-exportable credentials", makes this PC accept Restricted Admin and Remote Credential Guard connections, which sign in without sending a reusable password. Attackers set the value so that a stolen NTLM hash is enough to open a Remote Desktop session (pass the hash).',
    'DisableRestrictedAdmin not set, or not 0 (the policy AllowProtectedCreds = 1, which the Microsoft Security Baseline sets as MSB-10671, is shown as Info)', 'Not set: such logons are refused', 'None',
    'Read-only. Remove the value unless you connect to this PC with Remote Credential Guard or Restricted Admin on purpose.', N,
    eval_='Test-PlRestrictedAdmin',
    basis='VERIFIED: Remote Credential Guard (DisableRestrictedAdmin = 0 on the host accepts such connections); Policy CSP CredentialsDelegation (AllowProtectedCreds); security advisory 2871997 (off by default since 2014); MITRE ATT&CK T1550.002 (Aquatic Panda turned it on through the registry)',
    refs=[R_RCG, 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-credentialsdelegation', 'https://learn.microsoft.com/en-us/security-updates/securityadvisories/2016/2871997', R_T1550])
chk('CRED-LSADUMP', 'CRED', 'No dump of LSASS set up through crash reporting', 'Critical', ['T1003.001'],
    'Windows Error Reporting and the silent process exit monitor can be told to write a memory dump of lsass.exe to a folder. The dump holds the credentials LSASS keeps in memory, and Windows itself writes it, which slips past tools that watch for programs reading LSASS.',
    'No LocalDumps key for lsass.exe, no full dumps for every program, no local dump in SilentProcessExit for lsass.exe, no lsass dump file', 'Absent', 'None',
    'Read-only. Delete the keys and values listed under Detail, delete the dump files, and find out who set them. Full dumps for every program are common on developer PCs.', N,
    eval_='Test-PlLsassDumpConfig', admin=True,
    basis='VERIFIED: Collecting User-Mode Dumps (LocalDumps per program, DumpType 2 = full dump, dumps of system services under the system profile); Deep Instinct LSASS Shtinkering (needs LocalDumps DumpType 2); MITRE ATT&CK T1003.001; INFERENCE: SilentProcessExit ReportingMode 2 (local dump) with GlobalFlag 0x200',
    refs=[R_WERDUMP, 'https://github.com/deepinstinct/Lsass-Shtinkering', R_T1003])
HK_USRSYS = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System'
chk('PERS-USERTOOLS', 'PERS', 'Task Manager and the registry editor are not blocked', 'Medium', ['T1112', 'T1685'],
    'Malware switches off Task Manager and the registry editor for the user, so that nobody ends its process or removes its start entry. Two policy values of the user do it without administrator rights. On a school PC or a kiosk whoever manages the PC may have set them.',
    'DisableTaskMgr and DisableRegistryTools absent or 0', 'Not set: both can be started', 'Low',
    'The user can start Task Manager and the registry editor again. Leave the values where whoever manages this PC blocked them on purpose.', N,
    targets=[reg(HK_USRSYS, 'DisableTaskMgr', None, eff=0, cmp='in', ok=[0]), reg(HK_USRSYS, 'DisableRegistryTools', None, eff=0, cmp='in', ok=[0])],
    basis='VERIFIED: Policy CSP ADMX_CtrlAltDel DisableTaskMgr (value and key), ADMX_ShellCommandPromptRegEditTools DisableRegedit (key), and the policy files of Windows 11 25H2 (CtrlAltDel.admx: DisableTaskMgr 1; Shell-CommandPrompt-RegEditTools.admx: DisableRegistryTools 1, or 2 to stop silent use as well)', refs=[R_CADCSP, R_REGEDITCSP, R_ADMX25H2])
chk('PERS-DRIFT', 'PERS', 'Settings Palisade applied still hold (no drift)', 'Medium', ['T1685', 'T1112'],
    'Palisade writes down every change it makes. When a setting it applied has changed since, something else changed it back: Group Policy or MDM, another tool, an update, a person, or malware lowering a protection.',
    'Every setting is still as Palisade left it', 'n/a', 'None',
    'Read-only. Each changed setting is listed under Detail with what Palisade set and when. Find out what changed it before applying it again.', N,
    eval_='Test-PlJournalDrift', admin=True,
    basis='INFERENCE: the change journal of this PC (the state read back after each change) compared with the state now')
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

pers('PERS-IFEO', 'No Image File Execution Options debugger or SilentProcessExit hijacks', 'Critical', ['T1546.012'],
     'IFEO "Debugger" and SilentProcessExit "MonitorProcess" values make Windows launch attacker code whenever a target executable starts or exits.', 'Test-PlIfeoFinding')
pers('PERS-ACCESSIBILITY', 'Accessibility binaries are genuine (sticky keys backdoor)', 'Critical', ['T1546.008'],
     'Replacing sethc/utilman/osk/narrator/magnify/displayswitch/atbroker, or Voice access and the text cursor indicator of Windows 11 (voiceaccess, eoaexperiences), with cmd.exe, or pointing their IFEO Debugger at a shell, gives a SYSTEM shell at the logon screen.', 'Test-PlAccessibilityFinding')
pers('PERS-WINLOGON', 'Winlogon and the sign-in screen load nothing beyond the default', 'Critical', ['T1547.004', 'T1556', 'T1547'],
     'Programs appended to Winlogon Shell or Userinit, a shell set by policy, other Winlogon start values, Notify packages, credential providers and Group Policy extensions all run at every sign-in, several of them with the password in hand. Windows ships each with one known content or a set of its own components, so anything else stands out.',
     'Test-PlWinlogonFinding',
     basis='VERIFIED: Winlogon Shell, Userinit and Notify per the MITRE ATT&CK technique page; INFERENCE: the other values and what a default Windows holds in them (docs/RESEARCH-1.10.md lists each with its source)',
     refs=['https://attack.mitre.org/techniques/T1547/004/', 'https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns'])
pers('PERS-APPINIT', 'AppInit_DLLs and AppCertDlls are empty', 'High', ['T1546.010', 'T1546.009'],
     'AppInit_DLLs load into every user32-linked process and AppCertDlls into every process created via CreateProcess*: both are classic system-wide injection points.', 'Test-PlAppInitFinding')
pers('PERS-LSA', 'No non-default LSA authentication, security or notification packages', 'High', ['T1547.002', 'T1547.005', 'T1556.002'],
     'Malicious LSA packages and password filters receive cleartext credentials at every logon and password change.', 'Test-PlLsaPackagesFinding')
pers('PERS-WMI', 'No suspicious WMI event subscriptions', 'High', ['T1546.003'],
     'Permanent WMI subscriptions (CommandLine/ActiveScript consumers) give fileless, reboot-surviving persistence.', 'Test-PlWmiFinding', admin=True)
pers('PERS-RUNKEYS', 'Run keys and Startup folders contain no suspicious entries', 'High', ['T1547.001'],
     'Run/RunOnce keys and Startup folders are the most common autostart locations for commodity malware and RATs.', 'Test-PlRunKeysFinding')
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
pers('PERS-TASKS', 'No suspicious scheduled tasks', 'High', ['T1053.005'],
     'Scheduled tasks are the most-used persistence mechanism in hands-on intrusions. Hidden tasks, encoded PowerShell and LOLBin actions stand out. A task registered without a security descriptor keeps running while Task Scheduler no longer lists it.', 'Test-PlTasksFinding',
     refs=['https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/'])
pers('PERS-SERVICES', 'No suspicious services (including svchost ServiceDll)', 'High', ['T1543.003'],
     'Malicious services, or legitimate svchost groups pointed at a rogue ServiceDll, run as SYSTEM at boot.', 'Test-PlServicesFinding')
pers('PERS-DRIVERS', 'No unsigned or suspicious kernel drivers', 'High', ['T1543.003', 'T1014', 'T1068'],
     'Unsigned, untrusted or user-path drivers indicate rootkits or BYOVD tooling.', 'Test-PlDriversFinding')
pers('PERS-NETSH', 'No non-default netsh helper DLLs', 'Medium', ['T1546.007'],
     'Netsh helper DLLs load whenever netsh runs, which some admin tooling does regularly.', 'Test-PlNetshFinding')
pers('PERS-PRINT', 'Print monitors and processors are Microsoft-signed', 'Medium', ['T1547.010', 'T1547.012'],
     'Port monitors and print processors are DLLs loaded by the SYSTEM spooler at boot.', 'Test-PlPrintFinding')
pers('PERS-TIMEPROV', 'Time providers are Microsoft-signed', 'Medium', ['T1547.003'],
     'W32Time loads provider DLLs as LocalService at startup.', 'Test-PlTimeProvidersFinding')
pers('PERS-BOOTEXEC', 'Session Manager BootExecute is default', 'High', ['T1547'],
     'BootExecute programs run before Win32 starts, ahead of AV.', 'Test-PlBootExecuteFinding')
pers('PERS-ROOTCA', 'No unexpected trusted root certificates', 'Medium', ['T1553.004'],
     'A rogue root CA lets an attacker intercept TLS silently and sign code that the machine trusts. Every root that is not on Microsoft\'s list of trusted roots is shown; one your organization, an antivirus or an inspection product added is expected.', 'Test-PlRootCaFinding')
pers('PERS-COM', 'Per-user COM overrides (review)', 'Low', ['T1546.015'],
     'HKCU CLSID InprocServer32 entries override machine COM registrations without admin rights. Common for persistence, but also used by OneDrive/Teams.', 'Test-PlComFinding')
pers('PERS-POLICY', 'No security-weakening policy values', 'High', ['T1685'],
     'Policy keys are where attackers and debloat scripts switch off Defender, updates, SmartScreen and logging.', 'Test-PlPolicyFinding')
pers('PERS-UNATTEND', 'No unattend/sysprep files with stored credentials', 'High', ['T1552.001'],
     'Leftover Unattend.xml/sysprep files often contain local admin passwords (in clear text or base64, not encrypted).', 'Test-PlUnattendFinding')
pers('PERS-LISTENERS', 'Non-Microsoft listeners on all interfaces (review)', 'Medium', ['T1571', 'T1219'],
     'Third-party or unsigned processes listening on 0.0.0.0/:: expose services, and are how backdoors and RATs accept connections.', 'Test-PlListenersFinding')

# ---- hiding places (1.15.0): the Hiding places part of the inventory, and the additions to the processes and
# drivers parts. docs/RESEARCH-1.15.md lists each place with its sources.
R_LOLD = 'https://www.loldrivers.io/'
R_ATT = 'https://attack.mitre.org/techniques/'
R_SIGMAPIPES = 'https://github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created'
pers('PERS-BITS', 'No BITS job starts a program when it ends', 'High', ['T1197'],
     'A BITS transfer job survives restarts and is retried for days, and it can name a program that BITS starts when the transfer completes or fails. Malware uses that to download itself again and to come back after it was removed, from a service of Windows that firewalls let through.',
     'Test-PlInventoryFinding', admin=True,
     basis='VERIFIED: MITRE ATT&CK T1197 (SetNotifyCmdLine, a program run when a job completes or errors) and Get-BitsTransfer -AllUsers (Microsoft Learn); INFERENCE: a job that downloads a program into a folder users can write',
     refs=[R_ATT + 'T1197/', 'https://learn.microsoft.com/en-us/powershell/module/bitstransfer/get-bitstransfer'])
pers('PERS-PSPROFILE', 'No PowerShell profile runs for every user or holds malware-like commands', 'Medium', ['T1546.013'],
     'A PowerShell profile runs at the start of every session that loads profiles. One in the folder of PowerShell runs for every account, administrators included, and a line added to an account\'s profile runs each time that account opens PowerShell.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the profile paths of PowerShell 7 under $PSHOME and the Documents folder (about_Profiles, Microsoft Learn) and MITRE ATT&CK T1546.013; INFERENCE: the WindowsPowerShell paths of Windows PowerShell 5.1, and which profiles to flag',
     refs=[R_ATT + 'T1546/013/', 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles'])
pers('PERS-SHORTCUTS', 'Shortcuts start what their name says', 'Medium', ['T1547.009', 'T1176.001'],
     'A shortcut on the desktop, in the Start menu or on the taskbar can be changed to start a script host with a download command, or the browser with an extension loaded from a folder, while it keeps its name and icon. Each click then runs the attacker\'s command.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1547.009 and T1176.001; INFERENCE: the browser switches and script hosts that are flagged',
     refs=[R_ATT + 'T1547/009/', R_ATT + 'T1176/001/'])
pers('PERS-BROWSEREXT', 'No browser extension is forced in or loaded from a folder', 'High', ['T1176.001'],
     'An extension sees every page the browser opens, passwords and cookies included. Malware installs its own through the ExtensionInstallForcelist policy or the Extensions registry keys, where the browser\'s page cannot remove it, or loads it unpacked from a folder.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the Extensions registry keys and their update_url value, which must point to the Chrome Web Store on Windows (Chrome for Developers), the install locations 4 (unpacked) and 8 (command line) of an extension (Chromium source, manifest.mojom); INFERENCE: the ExtensionInstallForcelist policy key and its entries of an id and an update address, and that the preferences keep extensions under extensions.settings',
     refs=[R_ATT + 'T1176/001/', 'https://chromeenterprise.google/policies/#ExtensionInstallForcelist', 'https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions',
           'https://chromium.googlesource.com/chromium/src/+/main/extensions/common/mojom/manifest.mojom'])
pers('PERS-PORTPROXY', 'No port forwarding rules (netsh portproxy)', 'Medium', ['T1090.001'],
     'A rule of netsh interface portproxy makes the IP Helper service listen on a port and pass every connection on: an attacker reaches other computers through this one, or puts Remote Desktop behind a harmless-looking port. A default Windows has none.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the v4tov4, v4tov6, v6tov4 and v6tov6 rules of netsh interface portproxy (Microsoft Learn) and MITRE ATT&CK T1090.001; INFERENCE: that the IP Helper service does the forwarding and keeps the rules under its PortProxy key',
     refs=[R_ATT + 'T1090/001/', 'https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy'])
pers('PERS-HIDDENACCT', 'No local account is hidden', 'High', ['T1564.002', 'T1036.010'],
     'A value of 0 under Winlogon\\SpecialAccounts\\UserList hides an account from the sign-in screen and from Settings, and a name that ends in $ is left out by net user. An attacker keeps an administrator account that way.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1564.002 (the SpecialAccounts\\UserList value) and T1036.010',
     refs=[R_ATT + 'T1564/002/', R_ATT + 'T1036/010/'])
pers('PERS-REMOTE', 'No unknown doors for signing in from elsewhere', 'High', ['T1098.004', 'T1505.005', 'T1021.001', 'T1021.004'],
     'An SSH key in an authorized_keys file signs in without a password, so does a certificate of an authority named by TrustedUserCAKeys, a changed DefaultShell or a ForceCommand in sshd_config runs a program at each SSH sign-in, a Subsystem line starts any program for a client that asks for it, a replaced Remote Desktop service DLL (RDP Wrapper) and shadowing without consent let others into sessions. None of them is a program that a list of startup entries shows.',
     'Test-PlInventoryFinding', admin=True,
     basis='VERIFIED: the OpenSSH key files and DefaultShell (Microsoft Learn), MITRE ATT&CK T1098.004 and T1505.005; INFERENCE: the Shadow values 2 and 4 (control or view without the user\'s permission)',
     refs=[R_ATT + 'T1098/004/', R_ATT + 'T1505/005/', 'https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration'])
pers('PERS-ADS', 'Nothing is hidden in alternate data streams or as hidden program files', 'Medium', ['T1564.004', 'T1564.001'],
     'An NTFS file or folder can hold more streams than the one Explorer shows; malware keeps a program or a script in one and starts it from there. Program files marked hidden and system are left out by Explorer and dir.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1564.004 and T1564.001; INFERENCE: the folders read and the stream names programs write (Zone.Identifier and the like)',
     refs=[R_ATT + 'T1564/004/', R_ATT + 'T1564/001/'])
pers('PERS-OFFICE', 'Office loads nothing at start from files, and macros stay in check', 'Medium', ['T1137.001', 'T1137.006', 'T1137'],
     'Word loads every template and add-in in its STARTUP folder, Excel every workbook in XLSTART, and the macros of Normal.dotm run in every document. Macro malware also turns on trust in the VBA object model, or every macro, so its next document needs no click.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1137.001 and T1137.006; INFERENCE: the folders, the Trust Center values (AccessVBOM, VBAWarnings, Outlook Level) and LoadMacroProviderOnBoot',
     refs=[R_ATT + 'T1137/001/', R_ATT + 'T1137/006/'])
pers('PERS-EARLYBOOT', 'Nothing unexpected runs around the start of Windows', 'High', ['T1542.001', 'T1688', 'T1037'],
     'SetupComplete.cmd and ErrorHandler.cmd run as SYSTEM after an installation or upgrade, Reset this PC runs the scripts ResetConfig.xml names and keeps them through the reset, the firmware can hand Windows a program to run (WPBT), a service added to Safe Mode runs where security tools do not, and a file set to replace a Windows file at the next restart gets past the protection of running files.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: SetupComplete.cmd and ErrorHandler.cmd run with local system permissions (Microsoft Learn, Add a custom script to Windows Setup); WPBT binaries are stored in System32 and run at start (Eclypsium); MITRE ATT&CK T1542.001 and T1688; INFERENCE: the file name wpbbin.exe and which Safe Mode entries are flagged',
     refs=['https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup', 'https://eclypsium.com/research/everyone-gets-a-rootkit/', R_ATT + 'T1542/001/',
           'https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/resetconfig-xml-reference-s14'])
pers('PERS-EVASION', 'The tools that watch this PC are not blinded', 'High', ['T1685'],
     'ETWEnabled = 0 or the COMPlus_ETWEnabled variable stops .NET programs from reporting to Event Tracing for Windows, which security tools read; an AMSI provider that is not signed sees every script and can let any through; a code integrity policy can keep the drivers of security tools from loading; a persistent network filter (EDRSilencer) cuts a security product off from the network while it keeps running.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1685, and that AMSI providers enroll under HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers with their COM class under HKLM\\SOFTWARE\\Classes\\CLSID (Microsoft Learn, AMSI developer audience); INFERENCE: the ETWEnabled value and variables, and the policy files of App Control; 1.21.0: the persistent filters of EDRSilencer (its source) and how the filtering service stores them (seen on Windows 11 24H2, docs/REVIEW.md)',
     refs=[R_ATT + 'T1685/', 'https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience', 'https://github.com/netero1010/EDRSilencer',
           'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp'])
pers('PERS-DLLHIJACK', 'No phantom DLL waits where a Windows program looks for it', 'High', ['T1574.001'],
     'Some Windows services and programs load a DLL by name that Windows does not ship (wlbsctrl.dll, WptsExtensions.dll, TSMSISrv.dll and others). A file of that name in System32 runs inside the service, as SYSTEM, at every start.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1574.001; the DLL names and the programs that load them, from the research each entry of docs/RESEARCH-1.15.md cites',
     refs=[R_ATT + 'T1574/001/', 'https://itm4n.github.io/cdpsvc-dll-hijacking/', 'https://posts.specterops.io/lateral-movement-scm-and-dll-hijacking-primer-d2f61e8ab992', 'https://hijacklibs.net/'])
pers('PERS-PIPES', 'No named pipe of an attack tool is open', 'Critical', ['T1559', 'T1055'],
     'Cobalt Strike, Covenant, PoshC2 and other attack tools talk between their parts through named pipes, under default names that their operators often leave as they are. Such a pipe open now means the tool runs now.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the pipe names of four Sigma rules (SigmaHQ, Detection Rule License 1.1), named with their authors on each item',
     refs=[R_SIGMAPIPES, 'https://github.com/SigmaHQ/Detection-Rule-License'])
pers('PERS-MASQUERADE', 'No process poses as a Windows program', 'High', ['T1036.005'],
     'Malware names itself svchost.exe or lsass.exe and runs from another folder, takes a name one letter away (scvhost.exe), or starts a copy that the right parent did not start, so that a glance at a process list passes over it.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1036.005; INFERENCE: the folders and parents of the Windows programs, read on Windows 10 22H2',
     refs=[R_ATT + 'T1036/005/'])
pers('PERS-REGHIDE', 'No program or script is stored in the registry', 'High', ['T1027.011', 'T1112'],
     'Fileless malware keeps its code in a registry value (a program, a program in base64, a script) and starts it with a short command elsewhere, and gives values names with a NUL that regedit cannot show. No file on disk holds it. Binary data among the console settings (HKCU\\Console) is where the remote-access trojan ValleyRAT keeps its settings and plug-ins.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: MITRE ATT&CK T1027.011 and T1112; Splunk and Malwarebytes on ValleyRAT; INFERENCE: the parts of the registry walked and the markers of a program or a script',
     refs=[R_ATT + 'T1027/011/', R_ATT + 'T1112/'])
pers('PERS-VULNDRV', 'No known vulnerable or malicious driver is installed', 'High', ['T1068', 'T1014', 'T1543.003'],
     'An attacker with administrator rights loads a signed driver with a known flaw to reach the kernel and switch off security tools (bring your own vulnerable driver). Programs that tune hardware install such drivers too, and some of them let any user into the kernel.',
     'Test-PlInventoryFinding',
     basis='VERIFIED: the SHA-256 and Authenticode SHA-256 of the known samples in the LOLDrivers list (Apache License 2.0; tools/loldrivers.json says when it was read); the Authenticode hash as AppLocker computes it, compared on this PC',
     refs=[R_LOLD, 'https://github.com/magicsword-io/LOLDrivers', 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules'])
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
        {'cmp': 'in', 'ok': [1, 2], 'rec': 1, 'why': 'The 26H2 baseline and the refreshed 24H2 and 25H2 baselines (October 2026) set 1, prompt for credentials on the secure desktop, which is also the Policy CSP default; the transcription has 2 (prompt for consent), which is still accepted.', 'ref': R_BASE26POST},
    ('HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS', 'SECUREPROTOCOLS'):
        {'cmp': 'in', 'ok': [2560, 10240], 'why': 'The 26H2 baseline changes "Turn off encryption support" to TLS 1.2 and TLS 1.3 (10240, 0x2800, per inetres.admx), because TLS 1.1 is obsolete; 25H2 sets TLS 1.1 and 1.2 (2560).', 'ref': R_BASE26POST},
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
}
MSB_ACCEPT_USED = set()
# What Windows does while the setting is not configured, where the transcription says otherwise (1.34.0). None: it
# depends on the release, so the check names no value. Read in the explanation of each policy in the ADML files of
# Windows 11 26H2; SMB signing in the SMB signing page (required by default from 24H2 on, see NET-SMBSIGNCLI).
MSB_EFF = {'11009': 1, '10680': 3, '10690': 1, '10691': 1, '10210': None, '10212': None}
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
chk('LOCK-RUNLIST', 'LOCK', 'Run keys are not processed at sign-in', 'Medium', ['T1547.001'],
    'The Run keys are where most commodity malware registers itself, because a program needs no rights to write the one of its user. With this policy Explorer ignores both Run lists, so an entry there starts nothing.',
    'DisableLocalMachineRun = 1 and DisableCurrentUserRun = 1 ("Do not process the legacy run list")', 'Not set: the Run keys are processed', 'High',
    'Everything that starts from a Run key stops starting at sign-in: OneDrive, the Windows Security tray icon, updaters and most tray programs. Services, scheduled tasks and the Startup folder are not affected.', N,
    targets=[reg('HKLM\\' + POL_EXPLORER, 'DisableLocalMachineRun', 1, eff=None, absentStatus='Info'),
             reg('HKCU\\' + POL_EXPLORER, 'DisableCurrentUserRun', 1, eff=None, absentStatus='Info')],
    basis='VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Explorer on Windows 10 and 11 still honours it (the policy text names the run lists of Windows Vista and earlier)',
    refs=[R_ADMXLOGON])
chk('LOCK-RUNONCE', 'LOCK', 'RunOnce keys are not processed', 'Low', ['T1547.001'],
    'A RunOnce entry runs one time at the next sign-in or start and then deletes itself, which makes it a quiet way to run something after a restart. With this policy Windows ignores both RunOnce lists.',
    'DisableLocalMachineRunOnce = 1 and DisableCurrentUserRunOnce = 1 ("Do not process the run once list")', 'Not set: the RunOnce keys are processed', 'High',
    'Installers and updates that finish their work after a restart through RunOnce do not complete. Turn the lock off before installing software or drivers.', N,
    targets=[reg('HKLM\\' + POL_EXPLORER, 'DisableLocalMachineRunOnce', 1, eff=None, absentStatus='Info'),
             reg('HKCU\\' + POL_EXPLORER, 'DisableCurrentUserRunOnce', 1, eff=None, absentStatus='Info')],
    basis='VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Windows 10 and 11 still honour it',
    refs=[R_ADMXLOGON])
chk('LOCK-SHELLEXT', 'LOCK', 'Explorer loads approved shell extensions only', 'Low', ['T1546.015'],
    'A shell extension is a DLL that Explorer loads into itself for menus, icons and property sheets. With this policy Explorer runs only the extensions on the approved lists of the computer and of the user.',
    'EnforceShellExtensionSecurity = 1 ("Allow only per user or approved shell extensions")', 'Not set: any registered shell extension is loaded', 'Medium',
    'Menu entries, icon overlays and property pages of software that did not put itself on an approved list disappear from Explorer. The per-user list can be written without administrator rights, so this stops extensions registered for the whole computer, not ones a program adds for its own user.', N,
    targets=[reg('HKCU\\' + POL_EXPLORER, 'EnforceShellExtensionSecurity', 1, eff=None, absentStatus='Info')],
    basis='VERIFIED: the policy, its value name, its key and the two approved lists, per the Policy CSP page', refs=[R_ADMXEXPLORER])
chk('LOCK-OFFICEADDINS', 'LOCK', 'Office loads signed add-ins from trusted publishers only', 'Medium', ['T1137.006'],
    'An Office add-in is code that Word, Excel or PowerPoint load at every start. By default Office does not check who signed it. With this policy an add-in must be signed by a publisher on the trusted list or it is not loaded.',
    'RequireAddinSig = 1 and NoTBPromptUnsignedAddin = 1 for Word, Excel and PowerPoint ("Require that application add-ins are signed by Trusted Publisher", and block the others without asking)', 'Not set: add-ins are loaded without a signature check', 'High',
    'Add-ins without a signature, or signed by a publisher that is not trusted on this PC, stop loading, without a prompt to enable them; the publisher has to be trusted first.', N,
    targets=[reg(r'HKCU\Software\Policies\Microsoft\Office\16.0\%s\Security' % app, name, 1, eff=None, absentStatus='Info')
             for app in OFFICE_APPS for name in ('RequireAddinSig', 'NoTBPromptUnsignedAddin')],
    applies={'requiresFn': 'Test-PlOfficeInstalled', 'requiresText': NO_OFFICE},
    basis='VERIFIED: both policies are part of the Microsoft 365 Apps security baseline (read from an audit file of that baseline), and the DISA STIGs give their key under 16.0\\<app>\\Security (Word 2016 V-71059 and V-71063; Microsoft 365 Apps V-223337 and V-223384 for Excel and PowerPoint). INFERENCE: the key of RequireAddinSig for Excel and PowerPoint, by the pattern of Word',
    refs=[R_M365BASELINE, R_STIG365 + 'V-223337', R_STIG365 + 'V-223384'])
chk('LOCK-WSL', 'LOCK', 'WSL is off', 'Low', ['T1202', 'T1564.006'],
    'WSL runs a Linux system beside Windows, where Windows security tools see little of what it does. On a PC that does not need it, the lock keeps it from running at all.',
    'AllowWSL = 0', 'Not configured: WSL allowed', 'High',
    'No WSL distribution starts: Docker Desktop with the WSL engine, remote development in WSL and every Linux tool in WSL stop until the lock is turned off.', N,
    targets=[reg(WSL_POL, 'AllowWSL', 0, eff=None, absentStatus='Info')],
    applies={'requiresFn': 'Test-PlWslStoreInstalled', 'requiresText': NO_WSLSTORE},
    basis='VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL, DWORD 1 allowed, 0 disabled; read by WSL from the Store only)', refs=[R_WSLPOL, R_WSLADMX])
chk('LOCK-USBEXEC', 'LOCK', 'Programs cannot be started from removable disks', 'Medium', ['T1091'],
    'A USB drive or memory card is a way to bring a program onto a PC past every download check. With this policy Windows denies execute access on removable disks, so files there can be read and copied and not run.',
    'Removable Disks: Deny execute access (Deny_Execute = 1)', 'Not set: programs run from removable disks', 'Medium',
    'Portable programs, installers and scripts do not start from USB drives and memory cards until they are copied to the PC. Applies after a restart.', N,
    targets=[reg(POL_REMOVABLE + r'\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 'Deny_Execute', 1, eff=None, absentStatus='Info')], reboot=True,
    basis='VERIFIED: the policy, its value name and its key, per the Policy CSP page, which also says a change of access rights applies at restart', refs=[R_ADMXREMOVABLE])
chk('LOCK-USBALL', 'LOCK', 'All removable storage is blocked', 'Medium', ['T1091', 'T1052.001'],
    'Removable storage carries files in and data out without touching the network. With this policy Windows denies read and write access to every class of removable storage.',
    'All Removable Storage classes: Deny all access (Deny_All = 1)', 'Not set: removable storage is usable', 'High',
    'USB drives, memory cards, phones in file transfer mode, CD and DVD drives cannot be read or written by anyone on this PC. Applies after a restart.', N,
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
    '10702': ({'domainJoined': True, 'minUpdate': _LAPS_2023_04}, _LAPS_WHY, R_LAPS),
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
                if typ == 'String' and ok: ok = [str(x) for x in ok]
            # The transcribed Windows defaults are unverified (one was found wrong), so a generated check
            # passes only when the value is set, as Microsoft's Policy Analyzer compares baselines.
            t = reg(path, it['RegistryItem'], rec, type=typ, eff=eff, cmp=cmp, ok=ok,
                    absentStatus='Fail', requireSet=True)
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
        if 'Windows Defender' in loc or method == 'MpPreferenceAsr': applies['defender'] = True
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
            relation = {'ge': ' or higher', 'le': ' or lower', 'in': ' (also accepted: %s)' % ', '.join(str(x) for x in (acc.get('ok') or []) if x != t['rec'])}[acc['cmp']]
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
            ['Baseline'], targets=[t], applies=applies, admin=(method in ('auditpol', 'accountpolicy', 'secedit')),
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
KINDS = {'Registry', 'Service', 'MpPref', 'MpAsr', 'FwProfile', 'Smb', 'Feature', 'Audit', 'SecPol', 'EventLog', 'LocalUser', 'Appx'}
HIVES = ('HKLM\\', 'HKCU\\')
CMPS = {'eq', 'in', 'ge', 'le', 'range', 'absent', 'bits', 'empty', 'eqns', 'fn'}

ATTACK_DB = json.loads((pathlib.Path(__file__).resolve().parent / 'attack_enterprise.json').read_text(encoding='ascii'))
ATTACK_ACTIVE = ATTACK_DB['techniques']


FAMILIES = {'Home', 'Pro', 'Enterprise', 'Education', 'LTSC', 'Server', 'Other'}
APPLIES_KEYS = {'minBuild', 'maxBuild', 'minUbr', 'minUpdate', 'families', 'notFamilies', 'domainJoined', 'managed',
                'joined', 'defender', 'windowsFirewall', 'requiresFn', 'requiresAbsent', 'service', 'serviceAbsent', 'requiresText', 'why'}
RULE_KEYS = {'minBuild', 'maxBuild', 'minUpdate', 'families', 'notFamilies'}


def check_min_update(where, mu):
    """A minUpdate condition: the date of the update and, per release, the first revision that has it."""
    errs = []
    if not isinstance(mu, dict) or set(mu) != {'date', 'builds'}:
        return [where + ': minUpdate needs exactly date and builds']
    if not re.match(r'^\d{4}-\d{2}-\d{2}$', mu['date']): errs.append(where + ': minUpdate date not yyyy-mm-dd')
    seen = set()
    for e in mu['builds']:
        if set(e) - {'build', 'ubr', 'kb'} or not isinstance(e.get('build'), int) or not isinstance(e.get('ubr'), int):
            errs.append(where + ': minUpdate entry needs int build and ubr (and kb)')
            continue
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
                    if len(twin) != 1 or any(twin[0].get(k) != t.get(k) for k in ('type', 'rec', 'cmp', 'ok', 'off')) or 'recRules' in t:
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
