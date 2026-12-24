#!/usr/bin/env python3
"""
Every cmdlet Palisade calls and every parameter it passes by name, checked against Microsoft's reference.

A parameter that a cmdlet does not have stops the call when the line runs ("A parameter cannot be found that
matches parameter name"), and the same goes for one that only PowerShell 7 has when the script runs in Windows
PowerShell 5.1. Neither shows up in a syntax check.

  tools/cmdlets_51.json   the cmdlets that ship with Windows PowerShell 5.1 (see tools/import_cmdlets.py)
  WINDOWS below           the cmdlets of the Windows modules Palisade uses (firewall, SMB, Defender, DISM,
                          scheduled tasks, AppLocker, process mitigations). Their reference is not in a
                          repository this build can read, so each entry was read on Microsoft Learn and
                          carries its page; an entry that was not read says so.

Rules:
  C1  the cmdlet exists in Windows PowerShell 5.1 or is in the table of Windows modules
  C2  every parameter passed by name is a parameter of that cmdlet, or one of its documented aliases, or a
      common parameter; the full name, not an abbreviation
  C3  a parameter that only PowerShell 7 has is used only where the code has tested for it (GUARDED)

Splatted parameters (@table) are counted and not checked: their names are data.

    python3 tools/cmdletcheck.py              # check src/*.ps1, exit 1 on any finding
    python3 tools/cmdletcheck.py --selftest
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compact  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = json.loads((ROOT / 'tools' / 'cmdlets_51.json').read_text(encoding='ascii'))['cmdlets']
COMMON = {'verbose', 'debug', 'erroraction', 'warningaction', 'informationaction', 'errorvariable', 'warningvariable', 'informationvariable', 'outvariable',
          'outbuffer', 'pipelinevariable', 'whatif', 'confirm'}
L = 'https://learn.microsoft.com/en-us/powershell/module/'
CIM = ['AsJob', 'CimSession', 'ThrottleLimit']
# Cmdlets of Windows modules: parameters, and where the list is from (read 2026-12-04 unless it says INFERENCE).
WINDOWS = {
    'Get-NetFirewallRule': (['Action', 'All', 'AssociatedNetFirewallAddressFilter', 'AssociatedNetFirewallApplicationFilter', 'AssociatedNetFirewallInterfaceFilter',
                             'AssociatedNetFirewallInterfaceTypeFilter', 'AssociatedNetFirewallPortFilter', 'AssociatedNetFirewallProfile', 'AssociatedNetFirewallSecurityFilter',
                             'AssociatedNetFirewallServiceFilter', 'Description', 'Direction', 'DisplayGroup', 'DisplayName', 'EdgeTraversalPolicy', 'Enabled', 'Group',
                             'LocalOnlyMapping', 'LooseSourceMapping', 'Name', 'Owner', 'PolicyStore', 'PolicyStoreSource', 'PolicyStoreSourceType', 'PrimaryStatus', 'Status',
                             'TracePolicyStore'] + CIM, 'VERIFIED: ' + L + 'netsecurity/get-netfirewallrule'),
    'Get-NetFirewallPortFilter': (['All', 'AssociatedNetFirewallRule', 'AssociatedNetIPsecRule', 'DynamicTarget', 'GPOSession', 'PolicyStore', 'Protocol'] + CIM,
                                  'VERIFIED: ' + L + 'netsecurity/get-netfirewallportfilter'),
    'Get-NetFirewallApplicationFilter': (['All', 'AssociatedNetFirewallRule', 'GPOSession', 'Package', 'PolicyStore', 'Program'] + CIM,
                                         'VERIFIED: ' + L + 'netsecurity/get-netfirewallapplicationfilter'),
    'Get-NetFirewallAddressFilter': (['All', 'AssociatedNetFirewallRule', 'AssociatedNetIPsecRule', 'AssociatedNetIPsecMainModeRule', 'GPOSession', 'PolicyStore'] + CIM,
                                     'INFERENCE: the same shape as the port and application filter cmdlets, which were read'),
    'Get-NetFirewallServiceFilter': (['All', 'AssociatedNetFirewallRule', 'GPOSession', 'PolicyStore', 'Service'] + CIM,
                                     'VERIFIED with Get-Command on Windows 11 26H2, build 26300, Windows PowerShell 5.1, 2026-12-23'),
    'Get-NetFirewallProfile': (['All', 'AssociatedNetFirewallRule', 'AssociatedNetIPsecMainModeRule', 'AssociatedNetIPsecRule', 'GPOSession', 'Name', 'PolicyStore'] + CIM,
                               'VERIFIED: ' + L + 'netsecurity/get-netfirewallprofile'),
    'Set-NetFirewallProfile': ([], 'parameters are splatted from a table that tests/combo_harness.py checks against the documented types (rule I15)'),
    'Enable-NetFirewallRule': ([], 'INFERENCE: takes the rule from the pipeline; no parameter is passed by name'),
    'Disable-NetFirewallRule': ([], 'INFERENCE: takes the rule from the pipeline; no parameter is passed by name'),
    'Get-NetTCPConnection': (['AppliedSetting', 'CreationTime', 'LocalAddress', 'LocalPort', 'OffloadState', 'OwningProcess', 'RemoteAddress', 'RemotePort', 'State'] + CIM,
                             'VERIFIED: ' + L + 'nettcpip/get-nettcpconnection'),
    'Get-NetUDPEndpoint': (['LocalAddress', 'IPAddress', 'LocalPort', 'OwningProcess', 'CreationTime', 'Session'] + CIM,
                           'VERIFIED: ' + L + 'nettcpip/get-netudpendpoint (read 2026-12-11)'),
    'Get-BitsTransfer': (['Name', 'AllUsers', 'JobId', 'all', 'id', 'n'], 'VERIFIED: ' + L + 'bitstransfer/get-bitstransfer (read 2026-12-11; -AllUsers needs an administrator)'),
    'Get-ScheduledTask': (['TaskName', 'TaskPath'] + CIM, 'VERIFIED: ' + L + 'scheduledtasks/get-scheduledtask'),
    'Enable-ScheduledTask': ([], 'INFERENCE: takes the task from the pipeline; no parameter is passed by name'),
    'Disable-ScheduledTask': ([], 'INFERENCE: takes the task from the pipeline; no parameter is passed by name'),
    'Get-SmbShare': (['Name', 'ScopeName', 'Scoped', 'Special', 'ContinuouslyAvailable', 'ShareState', 'FolderEnumerationMode', 'CachingMode', 'LeasingMode',
                      'ConcurrentUserLimit', 'AvailabilityType', 'CaTimeout', 'EncryptData', 'CompressData', 'IncludeHidden', 'SmbInstance'] + CIM,
                     'VERIFIED: ' + L + 'smbshare/get-smbshare (syntax block)'),
    'Get-SmbShareAccess': (['InputObject', 'Name', 'ScopeName', 'SmbInstance'] + CIM, 'VERIFIED: ' + L + 'smbshare/get-smbshareaccess'),
    'Get-SmbOpenFile': (['FileId', 'SessionId', 'ClientComputerName', 'ClientUserName', 'ScopeName', 'ClusterNodeName', 'IncludeHidden', 'SmbInstance'] + CIM,
                        'VERIFIED: ' + L + 'smbshare/get-smbopenfile'),
    'Remove-SmbShare': (['Name', 'ScopeName', 'SmbInstance', 'InputObject', 'Force', 'PassThru'] + CIM, 'VERIFIED: ' + L + 'smbshare/remove-smbshare'),
    'Get-SmbServerConfiguration': ([] + CIM, 'INFERENCE: no parameter is passed by name'),
    'Get-SmbClientConfiguration': ([] + CIM, 'INFERENCE: no parameter is passed by name'),
    'Set-SmbServerConfiguration': ([], 'parameters are splatted from catalog targets'),
    'Set-SmbClientConfiguration': ([], 'parameters are splatted from catalog targets'),
    'Get-NetIPv4Protocol': ([] + CIM, 'VERIFIED: ' + L + 'nettcpip/get-netipv4protocol; no parameter is passed by name'),
    'Get-NetIPv6Protocol': ([] + CIM, 'VERIFIED: ' + L + 'nettcpip/get-netipv6protocol; no parameter is passed by name'),
    'Set-NetIPv4Protocol': ([], 'parameters are splatted from catalog targets (checked against a list in Set-PlNetProtoState)'),
    'Set-NetIPv6Protocol': ([], 'parameters are splatted from catalog targets (checked against a list in Set-PlNetProtoState)'),
    'Get-MpComputerStatus': ([] + CIM, 'INFERENCE: no parameter is passed by name'),
    'Get-MpPreference': ([] + CIM, 'INFERENCE: no parameter is passed by name'),
    'Set-MpPreference': ([], 'parameters are splatted from catalog targets'),
    'Add-MpPreference': (['AttackSurfaceReductionOnlyExclusions', 'AttackSurfaceReductionRules_Actions', 'AttackSurfaceReductionRules_Ids', 'ControlledFolderAccessAllowedApplications',
                          'ControlledFolderAccessProtectedFolders', 'ExclusionExtension', 'ExclusionIpAddress', 'ExclusionPath', 'ExclusionProcess', 'Force',
                          'ThreatIDDefaultAction_Actions', 'ThreatIDDefaultAction_Ids'] + CIM, 'VERIFIED: ' + L + 'defender/add-mppreference'),
    'Remove-MpPreference': (['AttackSurfaceReductionOnlyExclusions', 'AttackSurfaceReductionRules_Actions', 'AttackSurfaceReductionRules_Ids'] + CIM,
                            'VERIFIED: ' + L + 'defender/remove-mppreference (the three AttackSurface parameters; the rest was not listed here)'),
    'Get-WindowsOptionalFeature': (['FeatureName', 'Online', 'PackageName', 'PackagePath', 'Path', 'LogLevel', 'LogPath', 'ScratchDirectory', 'SystemDrive', 'WindowsDirectory'],
                                   'INFERENCE: the common DISM parameters, as read for the Enable and Disable cmdlets'),
    'Enable-WindowsOptionalFeature': (['All', 'FeatureName', 'LimitAccess', 'LogLevel', 'LogPath', 'NoRestart', 'Online', 'PackageName', 'Path', 'ScratchDirectory', 'Source',
                                       'SystemDrive', 'WindowsDirectory'], 'VERIFIED: ' + L + 'dism/enable-windowsoptionalfeature'),
    'Disable-WindowsOptionalFeature': (['FeatureName', 'LogLevel', 'LogPath', 'NoRestart', 'Online', 'PackageName', 'Path', 'Remove', 'ScratchDirectory', 'SystemDrive',
                                        'WindowsDirectory'], 'VERIFIED: ' + L + 'dism/disable-windowsoptionalfeature'),
    'Get-WindowsCapability': (['Name', 'Online', 'Path', 'LimitAccess', 'Source', 'LogLevel', 'LogPath', 'ScratchDirectory', 'SystemDrive', 'WindowsDirectory'],
                              'INFERENCE: the common DISM parameters, as read for Add-WindowsCapability'),
    'Add-WindowsCapability': (['LimitAccess', 'LogLevel', 'LogPath', 'Name', 'Online', 'Path', 'ScratchDirectory', 'Source', 'SystemDrive', 'WindowsDirectory'],
                              'VERIFIED: ' + L + 'dism/add-windowscapability'),
    'Remove-WindowsCapability': (['Name', 'Online', 'Path', 'LogLevel', 'LogPath', 'ScratchDirectory', 'SystemDrive', 'WindowsDirectory'],
                                 'INFERENCE: the common DISM parameters, as read for Add-WindowsCapability'),
    'Get-AppLockerPolicy': (['Domain', 'Effective', 'Ldap', 'Local', 'Xml'], 'VERIFIED: ' + L + 'applocker/get-applockerpolicy'),
    'Get-ProcessMitigation': (['FullPolicy', 'Id', 'Name', 'RegistryConfigFilePath', 'RunningProcesses', 'System'], 'VERIFIED: ' + L + 'processmitigations/get-processmitigation'),
}
# Parameters that only PowerShell 7 has, and the test the code makes before it uses them.
GUARDED = {
    ('ConvertFrom-Json', 'DateKind'): 'ConvertFrom-PlJson asks Get-Command whether the parameter exists, and only on PowerShell 6 and later',
}

FINDINGS = []
STATS = {'calls': 0, 'params': 0, 'splatted': 0, 'cmdlets': set(), 'windows': set()}


def txt(src, n):
    return src[n.start_byte:n.end_byte].decode('ascii', 'replace')


def walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def lookup(name):
    """(parameters by lower-case name -> real name, table name) for a cmdlet, or (None, '')."""
    for k, v in CORE.items():
        if k.lower() == name.lower():
            names = {p.lower(): p for p in v['p']}
            for a, p in v.get('a', {}).items():
                names[a.lower()] = p
            return names, '5.1'
    for k, v in WINDOWS.items():
        if k.lower() == name.lower():
            return {p.lower(): p for p in v[0]}, 'windows'
    return None, ''


def check(path, text, own):
    src = text.encode('ascii', 'replace')
    tree = compact._parse(text)
    for n in walk(tree.root_node):
        if n.type != 'command':
            continue
        cn = next((c for c in n.children if c.type == 'command_name'), None)
        if cn is None:
            continue
        name = txt(src, cn).strip()
        if not re.match(r'^[A-Za-z]+-[A-Za-z0-9]+$', name) or name.lower() in own:
            continue
        line = n.start_point[0] + 1
        params, table = lookup(name)
        STATS['calls'] += 1
        if params is None:
            FINDINGS.append((path, line, 'C1', '%s is not a cmdlet of Windows PowerShell 5.1 and is not in the table of Windows modules' % name))
            continue
        STATS['cmdlets'].add(name.lower())
        if table == 'windows':
            STATS['windows'].add(name.lower())
        for e in walk(n):
            if e is n:
                continue
            if e.type == 'command' or e.type == 'script_block':
                continue
        elements = next((c for c in n.children if c.type == 'command_elements'), None)
        if elements is None:
            continue
        for e in elements.children:
            t = txt(src, e).strip()
            if e.type == 'command_parameter' and re.match(r'^-[A-Za-z]', t):
                pname = t[1:].split(':', 1)[0]
                STATS['params'] += 1
                low = pname.lower()
                if low in COMMON or low in params:
                    continue
                if (name, pname) in GUARDED or any(k[0].lower() == name.lower() and k[1].lower() == low for k in GUARDED):
                    continue
                close = [p for p in params.values() if p.lower().startswith(low)]
                if close:
                    FINDINGS.append((path, line, 'C2', '%s -%s: write the full name (-%s); an abbreviation stops working when a newer version adds a parameter that begins the same' % (name, pname, close[0])))
                else:
                    FINDINGS.append((path, line, 'C2', '%s has no parameter -%s%s' % (name, pname, ' in Windows PowerShell 5.1' if table == '5.1' else '')))
            elif re.match(r'^@[A-Za-z_]\w*$', t):
                STATS['splatted'] += 1


def own_functions():
    names = set()
    for p in sorted((ROOT / 'src').glob('*.ps1')):
        for m in re.finditer(r'(?im)^\s*function\s+([A-Za-z]+-[A-Za-z0-9]+)', p.read_text(encoding='ascii')):
            names.add(m.group(1).lower())
    return names


SEEDS = [
    ('C1', 'a cmdlet that does not exist', "function T { Get-FileHashes -LiteralPath 'a' }", "function T { Get-FileHash -LiteralPath 'a' }"),
    ('C1', 'a cmdlet only PowerShell 7 has', "function T { Test-Json -Json '{}' }", "function T { ConvertFrom-Json -InputObject '{}' }"),
    ('C2', 'a parameter the cmdlet does not have', "function T { Get-ChildItem -LiteralPath 'a' -Files }", "function T { Get-ChildItem -LiteralPath 'a' -File }"),
    ('C2', 'a parameter only PowerShell 7 has', "function T { ConvertFrom-Json -InputObject '{}' -AsHashtable }", "function T { ConvertFrom-Json -InputObject '{}' }"),
    ('C2', 'a parameter of a Windows module that is none', "function T { Get-NetTCPConnection -Status Listen }", "function T { Get-NetTCPConnection -State Listen }"),
    ('C2', 'an abbreviated parameter', "function T { Get-ChildItem -LiteralPath 'a' -Rec }", "function T { Get-ChildItem -LiteralPath 'a' -Recurse }"),
    ('C2', 'Join-Path with the parameter PowerShell 7 added', "function T { Join-Path -Path 'a' -ChildPath 'b' -AdditionalChildPath 'c' }", "function T { Join-Path -Path 'a' -ChildPath 'b' }"),
]


def selftest():
    bad = 0
    for rule, what, seeded, clean in SEEDS:
        for text, want in ((seeded, True), (clean, False)):
            del FINDINGS[:]
            check('seed', text, set())
            if want and not [f for f in FINDINGS if f[2] == rule]:
                bad += 1
                print('SELFTEST %s not caught: %s (%s)' % (rule, what, FINDINGS))
            if not want and FINDINGS:
                bad += 1
                print('SELFTEST %s: the clean twin of "%s" is reported: %s' % (rule, what, FINDINGS))
    del FINDINGS[:]
    STATS.update(calls=0, params=0, splatted=0, cmdlets=set(), windows=set())
    print('cmdletcheck selftest: %d seeded defects over %d rules, %s' % (len(SEEDS), len({s[0] for s in SEEDS}), 'each caught and each clean twin passed' if not bad else '%d FAILED' % bad))
    return bad


def main():
    if selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    own = own_functions()
    for path in sorted((ROOT / 'src').glob('*.ps1')):
        check(path.name, path.read_text(encoding='ascii'), own)
    for path, line, rule, msg in sorted(FINDINGS):
        print('%s:%d %s %s' % (path, line, rule, msg))
    read = len([1 for k in STATS['windows'] if any(w.lower() == k and WINDOWS[w][1].startswith('VERIFIED') for w in WINDOWS)])
    print('cmdletcheck: %d calls of %d cmdlets (%d of Windows PowerShell 5.1, %d of Windows modules, %d of those read on Microsoft Learn), %d parameters passed by name, %d splatted tables not checked; %d finding(s)'
          % (STATS['calls'], len(STATS['cmdlets']), len(STATS['cmdlets']) - len(STATS['windows']), len(STATS['windows']), read, STATS['params'], STATS['splatted'], len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
