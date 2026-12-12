#!/usr/bin/env python3
"""
Where a check that Palisade only reads is changed (the catalog field "routes").

Every listed row must offer a way to change it. For 467 checks that way is a value Palisade writes. The other
checks are read by an evaluator, or their targets are read-only: for those this table says which Windows page
changes the thing, which list in Palisade holds the items to act on, or, where nothing on the PC can change it
from a program, why not. The window shows each route as a command of the row (src/77_commands.ps1).

A route is {l: label, t: target, x: one or two sentences}. Targets:

  ms-settings:<page>   a page of Windows Settings. Only pages Microsoft documents are used:
                       https://learn.microsoft.com/windows/apps/develop/launch/launch-settings
  control:<name>       a Control Panel item by canonical name (control.exe /name <name>):
                       https://learn.microsoft.com/windows/win32/shell/controlpanel-canonical-names
                       The page lists supported systems up to Windows 8.1; that the name still opens the item on
                       Windows 10 and 11 is INFERENCE, so the window says so when the item does not open.
  <name>.msc           a management console in System32, opened with mmc.exe. INFERENCE: the file names are the
                       ones Windows ships; the window checks the file exists first (Home edition has no
                       secpol.msc or lusrmgr.msc) and says so when it does not.
  <name>.exe           a Windows tool by absolute path (System32, then the Windows folder).
  sysdir:<folder>      a folder under System32, opened in File Explorer.
  tab:inventory        the items behind an inventory finding, on the Running & persistence tab.
  none                 nothing to open: x says who or what changes it, and why Palisade does not.

Texts say what the person does there. They do not promise an outcome Palisade cannot verify.
"""
import re

WU = 'ms-settings:windowsupdate'
WSEC = 'ms-settings:windowsdefender'
BITLOCKER = 'control:Microsoft.BitLockerDriveEncryption'

TARGET_RE = re.compile(r'^(?:ms-settings:[a-z-]+|control:Microsoft\.[A-Za-z]+|[a-z0-9]+\.msc|[a-z0-9]+\.exe|sysdir:[a-z\\]+|tab:inventory|none)$')
# Settings pages named on the Microsoft Learn page above (checked 2026-12-03).
SETTINGS_PAGES = {'windowsupdate', 'windowsdefender', 'appsfeatures', 'startupapps', 'optionalfeatures', 'recovery',
                  'deviceencryption', 'otherusers', 'signinoptions', 'network-proxy', 'remotedesktop', 'printers'}

INVENTORY = [{'l': 'Show the flagged items', 't': 'tab:inventory',
              'x': 'Lists the items behind this finding on the Running & persistence tab. Each item there has its own actions.'}]
SECPOL = [{'l': 'Open Local Security Policy', 't': 'secpol.msc',
           'x': 'User rights are under Local Policies, User Rights Assignment. Palisade does not write user rights: a wrong entry can lock every account out. Home edition has no such console.'}]
SERVICES = [{'l': 'Open Services', 't': 'services.msc',
             'x': 'Start the service or set its start type there. Windows protects some security services, so even an administrator can be refused.'}]

ROUTES = {
    'UPD-SUPPORT': [{'l': 'Open Windows Update', 't': WU, 'x': 'Windows Update offers the next release when this PC can run it. Palisade cannot upgrade Windows.'}],
    'UPD-RECENT': [{'l': 'Open Windows Update', 't': WU, 'x': 'Check for updates there and install the latest quality update. Palisade does not install updates.'}],
    'UPD-PENDING': [{'l': 'Open Windows Update', 't': WU, 'x': 'Restart from there, or from the Start menu, to finish installing updates.'}],
    'UPD-WSUS': [{'l': 'Not changed on this PC', 't': 'none', 'x': 'The update server address comes from Group Policy or MDM. Whoever runs that server has to publish it over HTTPS and change the policy at its source.'}],
    'AV-PRIMARY': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Virus & threat protection shows which antivirus is active and lets you turn it on or update it.'}],
    'AV-TAMPER': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Tamper Protection is switched under Virus & threat protection settings. Windows does not let a program change it, so Palisade cannot.'}],
    'AV-SIGAGE': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Protection updates under Virus & threat protection fetches current security intelligence.'}],
    'AV-EXCL': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Exclusions are listed under Virus & threat protection settings. Remove the ones you do not recognise there.'}],
    'AV-AMSIPROV': [{'l': 'Not changed from one place', 't': 'none', 'x': 'An AMSI provider is registered by the security product that owns it. Repair or reinstall that product. Look into an unsigned or unknown provider before removing anything.'}],
    'NET-HOSTS': [{'l': 'Open the folder of the hosts file', 't': 'sysdir:drivers\\etc', 'x': 'Edit the file named hosts in an editor started as administrator and remove the lines listed under Detail.'}],
    'NET-PROXY': [{'l': 'Open Proxy settings', 't': 'ms-settings:network-proxy', 'x': 'Review or clear the proxy of this user there. The check is a review: a proxy your organisation set is expected.'}],
    'RA-RDPPORT': [{'l': 'Open Remote Desktop settings', 't': 'ms-settings:remotedesktop', 'x': 'Remote Desktop is switched on or off there. The port itself is a registry value that Palisade reports and does not change.'}],
    'CRED-LAPS': [{'l': 'Not changed on this PC', 't': 'none', 'x': 'Windows LAPS is switched on for managed PCs by Group Policy or Intune, which also say where the password is stored. There is no local switch that works on its own.'}],
    'CRED-URA': SECPOL,
    'CRED-DENYNET': SECPOL,
    'ACCT-PWREQ': [{'l': 'Open Other users in Settings', 't': 'ms-settings:otherusers', 'x': 'Give each account listed under Detail a password, or remove the account.'}],
    'ACCT-ADMINS': [{'l': 'Open Other users in Settings', 't': 'ms-settings:otherusers', 'x': 'Change an account from Administrator to Standard user there, or remove it. The check is a review: decide which members are expected.'}],
    'PRIV-PATHACL': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'Remove write access for ordinary users from each folder listed under Detail, or take the folder out of the system PATH. Palisade does not rewrite folder permissions.'}],
    'LOG-SYSMON': [{'l': 'Not installed by Palisade', 't': 'none', 'x': 'Sysmon is a separate Microsoft Sysinternals download that is installed with a configuration file. Palisade does not install software.'}],
    'PLAT-SECUREBOOT': [{'l': 'Open Recovery in Settings', 't': 'ms-settings:recovery', 'x': 'Secure Boot is a firmware setting. Advanced startup restarts into a menu whose Troubleshoot, Advanced options lead to the UEFI firmware settings.'}],
    'PLAT-TPM': [{'l': 'Open TPM Management', 't': 'tpm.msc', 'x': 'Shows whether a TPM is present and ready. A TPM that is switched off is enabled in the firmware setup of the PC.'}],
    'PLAT-SBCERT': [{'l': 'Open Windows Update', 't': WU, 'x': 'The newer Secure Boot certificates arrive with Windows updates and with firmware updates from the PC maker. Palisade does not write firmware variables.'}],
    'PLAT-VBS': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Device security, Core isolation shows what is running. The settings Palisade can write are their own checks; virtualization must also be enabled in the firmware.'}],
    'PLAT-SAC': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Smart App Control is under App & browser control. Windows limits when it can be switched back on, so read its page before turning it off.'}],
    'PLAT-BCD': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'Boot options are changed with bcdedit from a prompt started as administrator. A wrong boot option can stop Windows from starting, so Palisade only reports them.'}],
    'PLAT-MITIGATIONS': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Exploit protection settings are under App & browser control, System settings.'}],
    'PLAT-APPCONTROL': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'Application control needs a policy designed and tested for this PC (App Control for Business or AppLocker). Palisade does not write one.'}],
    'DATA-BITLOCKER': [{'l': 'Open BitLocker Drive Encryption', 't': BITLOCKER, 'x': 'Turn BitLocker on for the Windows drive there (Pro, Enterprise and Education) and keep the recovery key somewhere safe.'},
                       {'l': 'Open Device encryption in Settings', 't': 'ms-settings:deviceencryption', 'x': 'Home edition: switch Device encryption on there when the PC supports it.'}],
    'DATA-DEVENC': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the value PreventDeviceEncryption under HKLM\\SYSTEM\\CurrentControlSet\\Control\\BitLocker. If a script or a policy set it, it may set it again.'},
                    {'l': 'Open Device encryption in Settings', 't': 'ms-settings:deviceencryption', 'x': 'Once the value is gone, switch Device encryption on there when the PC supports it.'}],
    'PLAT-BLPIN': [{'l': 'Open BitLocker Drive Encryption', 't': BITLOCKER, 'x': 'Lists how the Windows drive is unlocked at startup. A startup PIN also needs the policy that requires additional authentication at startup.'}],
    'SVC-DEFENDER': SERVICES, 'SVC-FIREWALL': SERVICES, 'SVC-EVENTLOG': SERVICES, 'SVC-WSC': SERVICES, 'SVC-SENSE': SERVICES,
    'PLAT-SPECEXEC': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'The registry values that switch these mitigations off are listed under Detail. Remove them only when you know why they were set; Palisade reports them and does not edit them.'}],
    'CRED-HIVEACL': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'Microsoft describes the repair for CVE-2021-36934 (reset the permissions, then remove old shadow copies) in the source listed under Basis. Palisade does not rewrite file permissions.'}],
    'LOG-MININT': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the key named MiniNt under HKLM\\SYSTEM\\CurrentControlSet\\Control, then restart. Palisade removes values, not whole keys.'}],
    'AV-THREATACTIONS': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Threats allowed on this device are under Virus & threat protection, Protection history, Allowed threats. Actions set for a severity come from Group Policy, Intune or Set-MpPreference and are changed there.'}],
    'CRED-RESTRICTDELEG': [{'l': 'Open Local Group Policy Editor', 't': 'gpedit.msc', 'x': 'The policy is Restrict delegation of credentials to remote servers, under Computer Configuration, Administrative Templates, System, Credentials Delegation. Pick the mode there; Home edition has no such console.'}],
    'PLAT-SECSVC': [{'l': 'Open Windows Security', 't': WSEC, 'x': 'Device security, Core isolation details shows which protections run. What a service needs from the firmware is set in the firmware setup of the PC.'}],
    'CRED-RESTRICTEDADMIN': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the value DisableRestrictedAdmin under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa, or set it to 1, unless you connect to this PC with Remote Credential Guard or Restricted Admin on purpose.'}],
    'CRED-LSADUMP': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the keys and the value listed under Detail, then delete any dump files in the folders they name. Palisade removes values, not whole keys.'}],
    'ACCT-HIDDEN': [{'l': 'Open Local Users and Groups', 't': 'lusrmgr.msc', 'x': 'Disable or delete the accounts listed under Detail that you do not know. Home edition has no such console: use net user in a prompt started as administrator.'},
                    {'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the value named after the account under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList to show it on the sign-in screen again.'}],
    'NET-PORTPROXY': [{'l': 'Not changed by Palisade', 't': 'none', 'x': 'In a prompt started as administrator, netsh interface portproxy show all lists the rules and netsh interface portproxy delete v4tov4 listenport=<port> listenaddress=<address> removes one (v4tov6, v6tov4 or v6tov6 for the other kinds).'}],
    'RA-SHADOW': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Set Shadow to 0, 1 or 3 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services (the policy), or, with no policy, under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp.'}],
    'PERS-DRIFT': [{'l': 'Not changed from one place', 't': 'none', 'x': 'Each setting listed under Detail has its own row: apply it again there, or replay its entry on the Changes tab. If Group Policy or MDM manages the setting, change it there, or it changes back at the next refresh.'}],
    'PERS-SAFEBOOT': [{'l': 'Open Registry Editor', 't': 'regedit.exe', 'x': 'Delete the key named after the service under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal or Network, as Detail says, once you know it is not your security software. Palisade removes values, not whole keys.'}],
    'NET-WPP': [{'l': 'Open Printers & scanners', 't': 'ms-settings:printers', 'x': 'Windows protected print mode is switched under Printer preferences on Windows versions that have it. The check is a review.'}],
}


def is_read_only(check):
    """The same rule as Test-PlCheckChangeable (src/55_profiles.ps1), negated."""
    if check.get('targetsFn'):
        return False
    return not any(not t.get('readonly') for t in check.get('targets', []))


def apply(checks):
    """Adds routes to every check Palisade cannot write. Returns a list of error texts."""
    errs = []
    known = {c['id'] for c in checks}
    for cid in ROUTES:
        if cid not in known:
            errs.append('routes: unknown check ' + cid)
    for c in checks:
        cid = c['id']
        ro = is_read_only(c)
        routes = ROUTES.get(cid)
        if routes is None and ro:
            if c.get('eval') == 'Test-PlInventoryFinding':
                routes = INVENTORY
            elif c.get('eval') == 'Test-PlUserRightBaseline':
                routes = SECPOL
        if not ro:
            if routes is not None:
                errs.append('routes: %s can be written by Palisade and needs no route' % cid)
            continue
        if not routes:
            errs.append('routes: %s is read-only and has no route: a listed row must say how it is changed' % cid)
            continue
        if len(routes) > 2:
            errs.append('routes: %s has more than two routes' % cid)
        for r in routes:
            if sorted(r) != ['l', 't', 'x']:
                errs.append('routes: %s has a route with the wrong fields' % cid)
                continue
            if not TARGET_RE.match(r['t']):
                errs.append('routes: %s has an unknown target %r' % (cid, r['t']))
            if r['t'].startswith('ms-settings:') and r['t'][12:] not in SETTINGS_PAGES:
                errs.append('routes: %s opens a Settings page that is not on the documented list: %s' % (cid, r['t']))
            if not (8 <= len(r['l']) <= 48) or r['l'].endswith('.'):
                errs.append('routes: %s label %r must be 8 to 48 characters without a full stop' % (cid, r['l']))
            if (r['t'] == 'none') != r['l'].startswith('Not '):
                errs.append('routes: %s: a label starts with "Not " exactly when nothing is opened' % cid)
            if len(r['x']) < 40 or not r['x'].endswith('.'):
                errs.append('routes: %s needs an explanation sentence' % cid)
            for bad in (chr(0x2014), chr(0x2013), '  '):
                if bad in r['l'] + r['x']:
                    errs.append('routes: %s text has a dash or a double space' % cid)
            try:
                (r['l'] + r['x']).encode('ascii')
            except UnicodeEncodeError:
                errs.append('routes: %s text is not ASCII' % cid)
        c['routes'] = [dict(r) for r in routes]
    return errs
