"""
Palisade heuristics ("detection content as data").
Generates gen/rules.json, embedded in Palisade.ps1 and consumed by the inventory classifier.
All regexes stay inside the common subset of .NET and Python `re` syntax (global (?i) at
the start, non-capturing groups, no named groups, no possessive quantifiers, no \\p{}), so
tests/test_rules.py can execute the exact same patterns against a labeled corpus.
"""
import base64, json, pathlib, re, sys

PS_CTX = r'(?i)\b(?:powershell|pwsh)(?:_ise)?(?:\.exe)?\b'

# Between the name of a program and its arguments stands .exe or not, and a closing quote or not (1.32.0): Windows
# records most command lines as "C:\Windows\System32\certutil.exe" -urlcache ..., and before 1.32.0 that quote kept
# most of these rules from matching. 'stock' marks the two that Windows' own tasks fit (UninstallSMB1ClientTask runs
# a script of Windows with a hidden window and a bypass), see Measure-PlInvItem.
ARG_RULES = [
    {'id': 'enc', 'w': 40, 'ctx': PS_CTX, 'why': 'Encoded PowerShell command',
     're': r'(?i)(?:^|\s)[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+["\']?[a-z0-9+/]{16,}={0,2}'},
    {'id': 'hidden', 'w': 15, 'stock': True, 'ctx': PS_CTX, 'why': 'Hidden PowerShell window',
     're': r'(?i)(?:^|\s)[-/]w(?:i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+["\']?(?:h|hi|hid|hidd|hidde|hidden|1)\b'},
    {'id': 'bypass', 'w': 10, 'stock': True, 'ctx': PS_CTX, 'why': 'Execution policy bypass',
     're': r'(?i)(?:^|\s)[-/](?:ep|ex|exe|exec|execu|execut|executi|executio|execution|executionp|executionpo|executionpol|executionpoli|executionpolic|executionpolicy)\s+["\']?(?:bypass|unrestricted)\b'},
    {'id': 'cradle', 'w': 30, 'why': 'Download cradle',
     're': r'(?i)(?:downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|invoke-restmethod|start-bitstransfer|\biwr\s|\birm\s|bitsadmin(?:\.exe)?["\']?\s+/transfer|certutil(?:\.exe)?["\']?\s.*[-/](?:urlcache|verifyctl)|curl(?:\.exe)?["\']?\s.*https?://|wget(?:\.exe)?["\']?\s.*https?://)'},
    {'id': 'iex', 'w': 25, 'why': 'Invoke-Expression of dynamic content',
     're': r'(?i)(?:\biex\b|invoke-expression)'},
    {'id': 'proxyexec', 'w': 40, 'why': 'Signed-binary proxy execution (mshta / regsvr32 / rundll32)',
     're': r'(?i)(?:\bmshta(?:\.exe)?["\']?\s+["\']?(?:https?|ftp|javascript|vbscript):|\bregsvr32(?:\.exe)?["\']?\s.*/i:\s*["\']?(?:https?|ftp)|scrobj\.dll|\brundll32(?:\.exe)?["\']?\s.*javascript:|mshtml(?:\.dll)?\s*,\s*runhtmlapplication)'},
    {'id': 'b64', 'w': 20, 'why': 'Base64 decoding in command',
     're': r'(?i)frombase64string'},
    {'id': 'memload', 'w': 15, 'why': 'In-memory assembly load or decompression',
     're': r'(?i)(?:reflection\.assembly\]::load|\[system\.reflection\.assembly\]|io\.compression\.(?:gzipstream|deflatestream)|\s-bxor\s)'},
    {'id': 'deftamper', 'w': 35, 'why': 'Changes Microsoft Defender settings',
     're': r'(?i)(?:set|add)-mppreference\s.*-(?:exclusion|disable)'},
    {'id': 'recovery', 'w': 45, 'why': 'Recovery inhibition (shadow copy / backup deletion)',
     're': r'(?i)(?:vssadmin(?:\.exe)?["\']?\s+(?:delete\s+shadows|resize\s+shadowstorage)|wbadmin(?:\.exe)?["\']?\s+delete|bcdedit(?:\.exe)?["\']?\s.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|wmic(?:\.exe)?["\']?\s+shadowcopy\s+delete|win32_shadowcopy)'},
    {'id': 'envsub', 'w': 20, 'why': 'Environment-variable substring obfuscation',
     're': r'%\w+:~-?\d+(?:,-?\d+)?%'},
    {'id': 'longb64', 'w': 10, 'why': 'Long base64 blob in arguments',
     're': r'(?i)[a-z0-9+/]{150,}={0,2}'},
    {'id': 'headless', 'w': 25, 'why': 'conhost --headless (windowless child process)',
     're': r'(?i)\bconhost(?:\.exe)?["\']?\s+-{1,2}headless'},
    {'id': 'wmicexec', 'w': 25, 'why': 'WMIC process creation',
     're': r'(?i)\bwmic(?:\.exe)?["\']?\s.*process\s+call\s+create'},
    {'id': 'tunnel', 'w': 30, 'why': 'Tunneling / reverse port-forward tool',
     're': r'(?i)(?:\bngrok\b|\bcloudflared\b|\bchisel\b|\bfrpc\b|\bplink(?:\.exe)?["\']?\s.*\s-r\s|\bssh(?:\.exe)?["\']?\s.*\s-r\s|\bcode(?:\.exe)?["\']?\s+tunnel\b)'},
    {'id': 'userscript', 'w': 25, 'why': 'Script host runs a script from a user-writable folder',
     're': r'(?i)\b(?:wscript|cscript|mshta|powershell|pwsh)(?:\.exe)?["\']?\s.*\\(?:users\\[^\\]+\\appdata|users\\public|programdata|windows\\temp|appdata\\(?:local|roaming))\\[^"\']*?\.(?:vbs|vbe|js|jse|wsf|wsh|hta|ps1|bat|cmd)\b'},
    {'id': 'schtask', 'w': 15, 'why': 'Creates a scheduled task',
     're': r'(?i)\bschtasks(?:\.exe)?["\']?\s+/create'},
    {'id': 'runkey', 'w': 20, 'why': 'Writes a Run key',
     're': r'(?i)\breg(?:\.exe)?["\']?\s+add\s.*\\currentversion\\run'},
    # Any account and any local group (1.35.0, R-494): the group is called Administratoren or Administrateurs in other
    # languages and can stand in quotes, "net user name /add" needs no password, and Remote Desktop Users is a way in too.
    {'id': 'netuser', 'w': 30, 'why': 'Creates an account or adds one to a local group',
     're': r'(?i)\bnet1?(?:\.exe)?["\']?\s+(?:user|localgroup)\s[^&|]{1,300}?\s/add\b'},
    {'id': 'rawip', 'w': 15, 'why': 'URL pointing at a raw IP address',
     're': r'(?i)https?://\d{1,3}(?:\.\d{1,3}){3}'},
    {'id': 'ordinal', 'w': 15, 'why': 'rundll32 export called by ordinal',
     're': r'(?i)\brundll32(?:\.exe)?["\']?\s.*,\s*#\d+'},
    {'id': 'msiurl', 'w': 30, 'why': 'msiexec installs a package from a URL',
     're': r'(?i)\bmsiexec(?:\.exe)?["\']?\s.*[-/](?:i|package|a|p|update)\s*["\']?https?://'},
    {'id': 'certdecode', 'w': 25, 'why': 'certutil decode',
     're': r'(?i)\bcertutil(?:\.exe)?["\']?\s.*[-/]decode'},
    {'id': 'charcode', 'w': 15, 'why': 'Char-code string building',
     're': r'(?i)\[char\]\s*\d+\s*\+\s*\[char\]'},
]
COUNT_RULES = [{'id': 'caret', 'char': '^', 'min': 3, 'w': 15, 'why': 'cmd caret obfuscation'}]

# Text direction controls: embeddings and overrides (U+202A to U+202E) and isolates (U+2066 to U+2069). U+202E is
# the right-to-left override of ATT&CK T1036.002, which makes "photo_high_re<U+202E>gnp.js" read
# "photo_high_resj.png". Tested on the name, the path and the command line of an item, scored once. The marks
# U+200E and U+200F are left out on purpose: right-to-left scripts use them in ordinary names and they reverse
# nothing. Written with \u escapes, which .NET and Python both read, so no invisible character sits in this file.
BIDI = {'re': '[\\u202a-\\u202e\\u2066-\\u2069]', 'w': 35,
        'why': 'Text direction control character in the name, path or command line: it is not what it reads as'}

# First match wins. Applied to the lower-cased, environment-expanded path.
PATH_RULES = [
    {'cls': 'RecycleBin', 'w': 40, 're': r'(?i)\\\$recycle\.bin\\'},
    {'cls': 'Network', 'w': 20, 're': r'(?i)^\\\\[^?.]'},
    {'cls': 'UserTemp', 'w': 30, 're': r'(?i)^[a-z]:\\users\\[^\\]+\\appdata\\local\\temp\\'},
    # Folders in C:\Windows where a standard user can create files. Added in 1.35.0 (R-492) after a walk over the folders of 26H2
    # with the permission test of Palisade; icacls shows Users:(CI)(WD,AD) on spool\PRINTERS and spool\SERVERS and
    # Everyone:(R,W) on MachineKeys.
    {'cls': 'WindowsWritable', 'w': 30, 're': r'(?i)^[a-z]:\\windows\\(?:temp|tasks|tracing|debug|registration\\crmlog|system32\\spool\\(?:drivers\\color|printers|servers)|system32\\microsoft\\crypto\\rsa\\machinekeys|system32\\tasks|syswow64\\tasks|system32\\com\\dmp|syswow64\\com\\dmp|system32\\fxstmp|syswow64\\fxstmp)\\'},
    {'cls': 'UserPublic', 'w': 25, 're': r'(?i)^[a-z]:\\users\\public\\'},
    {'cls': 'UserDownloads', 'w': 25, 're': r'(?i)^[a-z]:\\users\\[^\\]+\\downloads\\'},
    {'cls': 'UserAppData', 'w': 15, 're': r'(?i)^[a-z]:\\users\\[^\\]+\\appdata\\'},
    {'cls': 'UserProfile', 'w': 20, 're': r'(?i)^[a-z]:\\users\\[^\\]+\\'},
    {'cls': 'ProgramData', 'w': 10, 're': r'(?i)^[a-z]:\\programdata\\'},
    {'cls': 'System', 'w': 0, 're': r'(?i)^[a-z]:\\windows\\(?:system32|syswow64|sysnative|winsxs|servicing|systemapps|immersivecontrolpanel|microsoft\.net)\\'},
    {'cls': 'Windows', 'w': 0, 're': r'(?i)^[a-z]:\\windows\\'},
    {'cls': 'ProgramFiles', 'w': 0, 're': r'(?i)^[a-z]:\\program files(?: \(x86\))?\\'},
    {'cls': 'DriveRoot', 'w': 20, 're': r'(?i)^[a-z]:\\[^\\]+$'},
    {'cls': 'Other', 'w': 5, 're': r'(?i)^.'},
]
USER_WRITABLE_CLASSES = ['RecycleBin', 'UserTemp', 'WindowsWritable', 'UserPublic', 'UserDownloads', 'UserAppData', 'UserProfile', 'ProgramData', 'DriveRoot']

# Untrusted (1.33.0): there is a signature and Windows does not trust it, as with a certificate anyone can make for
# themselves. It weighs as much as none. Not as much as a tampered file: old software whose certificate ran out and
# that was signed without a time stamp reads the same.
SIG_WEIGHTS = {'Unsigned': 25, 'Untrusted': 25, 'Invalid': 50, 'Missing': 10, 'ThirdParty': 0, 'ThirdParty-WHQL': 0, 'Microsoft': 0, 'Windows': 0, 'Unknown': 10}

# A program signed as part of Windows is part of Windows only where Windows installs it (1.26.4): the path classes
# below, and Microsoft's folders under ProgramData, where Defender keeps its platform. A copy anywhere else is a
# moved or renamed system program (ATT&CK T1036.003), which attackers use to run a signed tool under a name of
# their choice: it is not default Windows, and it adds this weight to the weight of its folder. Before 1.26.4 a
# copy of ping.exe named svchost.exe in ProgramData counted as default Windows, so "Not default Windows only"
# hid it, and a service or Run value that started it was no finding.
WINDOWS_PLACES = {'classes': ['System', 'Windows', 'ProgramFiles'], 're': r'(?i)^[a-z]:\\programdata\\microsoft\\', 'w': 15,
                  'why': 'Windows program outside the folders Windows installs it to (a moved or renamed copy)'}

LOLBINS = ['powershell.exe', 'pwsh.exe', 'powershell_ise.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe',
           'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msiexec.exe', 'installutil.exe',
           'regasm.exe', 'regsvcs.exe', 'msbuild.exe', 'cmstp.exe', 'wmic.exe', 'forfiles.exe', 'conhost.exe',
           'schtasks.exe', 'curl.exe', 'hh.exe', 'odbcconf.exe', 'pcalua.exe', 'scriptrunner.exe', 'msxsl.exe',
           'ieexec.exe', 'presentationhost.exe', 'esentutl.exe', 'expand.exe', 'extrac32.exe', 'finger.exe',
           'ftp.exe', 'msdt.exe', 'bash.exe', 'wsl.exe', 'mavinject.exe', 'syncappvpublishingserver.exe',
           'control.exe', 'infdefaultinstall.exe', 'msconfig.exe', 'xwizard.exe']

# Exclusions of Microsoft Defender to avoid (1.35.0, R-483): folders, file types and programs of "Exclusions to avoid in
# Microsoft Defender Antivirus and Defender for Endpoint"
# (https://learn.microsoft.com/en-us/defender-endpoint/common-exclusion-mistakes-microsoft-defender-antivirus).
# Decisions: pictures (gif, jpg, jpeg, png) are left for review, as the page allows them on PCs kept up to date; psm1, jse,
# lnk, iso, img, vhd, vhdx, wsh, msix and appx are added, which Windows opens or runs just as well; the folders of single
# programs under Program Files are left for review, because only administrators can write there.
EXCLUSION_RISK = {
    'ext': ['7z', 'bat', 'bin', 'cab', 'cmd', 'com', 'cpl', 'dll', 'exe', 'fla', 'gz', 'hta', 'inf', 'jar', 'java', 'job', 'js', 'ko', 'ko.gz',
            'msi', 'ocx', 'ps1', 'py', 'rar', 'reg', 'scr', 'sys', 'tar', 'tmp', 'url', 'vbe', 'vbs', 'wsf', 'zip',
            'psm1', 'jse', 'lnk', 'iso', 'img', 'vhd', 'vhdx', 'wsh', 'msix', 'appx'],
    'proc': ['acrord32.exe', 'addinprocess.exe', 'addinprocess32.exe', 'addinutil.exe', 'bash.exe', 'bginfo.exe', 'bitsadmin.exe', 'cdb.exe',
             'cmd.exe', 'cscript.exe', 'csi.exe', 'dbghost.exe', 'dbgsvc.exe', 'dnx.exe', 'dotnet.exe', 'excel.exe', 'fsi.exe', 'fsianycpu.exe',
             'iexplore.exe', 'java.exe', 'kd.exe', 'msbuild.exe', 'mshta.exe', 'ntkd.exe', 'ntsd.exe', 'outlook.exe', 'powerpnt.exe',
             'powershell.exe', 'psexec.exe', 'rcsi.exe', 'schtasks.exe', 'svchost.exe', 'windbg.exe', 'winword.exe', 'wmic.exe', 'wscript.exe',
             'wuauclt.exe'],
    'pathRe': r'(?i)^[a-z]:\\(?:users|temp|program files(?: \(x86\))?(?:\\java)?|windows(?:\\(?:prefetch|temp|syswow64|system32(?:\\(?:spool|catroot2))?))?)$',
}

# Programs that open what they are given (1.32.0): the file is rated, and they add no weight of their own, since
# Windows starts the first two itself all the time, and people install the others: script interpreters, which run the
# file they are given as wscript.exe does (1.34.0).
OPENERS = ['explorer.exe', 'mmc.exe', 'node.exe', 'python.exe', 'pythonw.exe', 'py.exe', 'pyw.exe', 'java.exe', 'javaw.exe',
           'perl.exe', 'wperl.exe', 'ruby.exe', 'rubyw.exe', 'php.exe', 'php-win.exe', 'deno.exe', 'bun.exe',
           'autohotkey.exe', 'autohotkey32.exe', 'autohotkey64.exe', 'autohotkeyu32.exe', 'autohotkeyu64.exe', 'autohotkeya32.exe',
           'autoit3.exe', 'autoit3_x64.exe', 'python3.exe', 'pythonw3.exe']
# The Python of the Microsoft Store also starts under the name of its version.
OPENERS += ['python%s3.%d.exe' % (w, n) for w in ('', 'w') for n in range(7, 20)]

# A program or a payload inside an alternate data stream of another file (ATT&CK T1564.004): Explorer and dir do not
# show the stream, and nothing installs a program that way.
ADS = {'w': 35, 'why': 'Runs from an alternate data stream, which Explorer does not show'}

RMM = [
    ('AnyDesk', 'rmm', r'(?i)anydesk'),
    ('TeamViewer', 'rmm', r'(?i)teamviewer'),
    ('ConnectWise ScreenConnect', 'rmm', r'(?i)screenconnect|connectwise\s*control'),
    ('Splashtop', 'rmm', r'(?i)splashtop'),
    ('RustDesk', 'rmm', r'(?i)rustdesk'),
    ('Atera', 'rmm', r'(?i)\batera\b|ateraagent'),
    ('NinjaOne', 'rmm', r'(?i)ninjarmm|ninjaone'),
    ('N-able / SolarWinds MSP', 'rmm', r'(?i)\bn-able\b|n-central|solarwinds\s*msp'),
    ('Kaseya VSA', 'rmm', r'(?i)kaseya|agentmon\.exe'),
    ('LogMeIn / GoTo', 'rmm', r'(?i)logmein|gotoassist|goto\s*resolve|gotomypc'),
    ('Ammyy Admin', 'rmm', r'(?i)ammyy'),
    ('UltraViewer', 'rmm', r'(?i)ultraviewer'),
    ('NetSupport Manager', 'rmm', r'(?i)netsupport|\\client32\.exe'),
    ('Remote Utilities', 'rmm', r'(?i)remote\s*utilities|rutserv'),
    ('VNC', 'rmm', r'(?i)\b(?:realvnc|tightvnc|ultravnc|tigervnc|winvnc|tvnserver|vncserver)\b'),
    ('Chrome Remote Desktop', 'rmm', r'(?i)chrome\s*remote\s*desktop|remoting_host'),
    ('Zoho Assist', 'rmm', r'(?i)zoho\s*assist|zohomeeting'),
    ('ManageEngine Endpoint Central', 'rmm', r'(?i)manageengine|desktop\s*central|endpoint\s*central'),
    ('SimpleHelp', 'rmm', r'(?i)simplehelp|simple-help'),
    ('MeshCentral', 'rmm', r'(?i)meshagent|meshcentral'),
    ('Action1', 'rmm', r'(?i)\baction1\b'),
    ('Level', 'rmm', r'(?i)level\.io|levelrmm'),
    ('Pulseway', 'rmm', r'(?i)pulseway'),
    ('Syncro', 'rmm', r'(?i)\bsyncro\b'),
    ('Datto RMM', 'rmm', r'(?i)datto\s*rmm|centrastage|aemagent'),
    ('Tactical RMM', 'rmm', r'(?i)tacticalrmm|tactical\s*rmm'),
    ('DWService', 'rmm', r'(?i)dwservice|dwagent'),
    ('Parsec', 'rmm', r'(?i)\bparsec\b'),
    ('Supremo', 'rmm', r'(?i)\bsupremo\b'),
    ('AeroAdmin', 'rmm', r'(?i)aeroadmin'),
    ('BeyondTrust / Bomgar', 'rmm', r'(?i)bomgar|beyondtrust\s*remote'),
    ('DameWare', 'rmm', r'(?i)dameware'),
    ('Radmin', 'rmm', r'(?i)\bradmin\b|rserver3'),
    ('ISL Online', 'rmm', r'(?i)isl\s*light|islalwayson|isl\s*online'),
    ('Iperius Remote', 'rmm', r'(?i)iperius\s*remote'),
    ('FleetDeck', 'rmm', r'(?i)fleetdeck'),
    ('Getscreen', 'rmm', r'(?i)getscreen'),
    # 1.33.0. Velociraptor is a forensics tool that ransomware groups installed to run commands
    # (https://blog.talosintelligence.com/velociraptor-leveraged-in-ransomware-attacks/); the vendor's names are in
    # https://docs.velociraptor.app/docs/deployment/clients/. The hard disk of that name (WD VelociRaptor) is not it.
    ('Velociraptor', 'rmm', r'(?i)(?<!wd )\bvelociraptor'),
    ('Tailscale', 'tunnel', r'(?i)tailscale'),
    ('ZeroTier', 'tunnel', r'(?i)zerotier'),
    ('ngrok', 'tunnel', r'(?i)\bngrok\b'),
    ('cloudflared', 'tunnel', r'(?i)cloudflared'),
    ('VS Code tunnel', 'tunnel', r'(?i)\bcode(?:\.exe)?\s+tunnel\b|code-tunnel'),
    # 1.33.0. NetBird: https://netbird.io/knowledge-hub/netbird-response-to-spear-phishing-campaign-targeting-financial-executives
    # and https://docs.netbird.io/get-started/install/windows. QEMU: a hidden virtual machine as a way into the network
    # (https://www.sophos.com/en-us/blog/qemu-abused-to-evade-detection-and-enable-ransomware-delivery); the names of
    # its programs are in https://www.qemu.org/docs/master/system/invocation.html. Not the guest agent (qemu-ga.exe),
    # and not the emulator of the Android SDK, which is a QEMU (its folder is INFERENCE).
    ('NetBird', 'tunnel', r'(?i)\bnetbird\b'),
    ('QEMU virtual machine', 'tunnel', r'(?i)^(?!.*\\(?:android-)?sdk\\emulator\\qemu\\).*\bqemu-system-'),
]

POLICY_WEAK = [
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender$', 'name': 'DisableAntiSpyware', 'bad': [1], 'sev': 'Critical', 'why': 'Defender disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender$', 'name': 'DisableAntiVirus', 'bad': [1], 'sev': 'Critical', 'why': 'Defender AV disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender\\real-time protection$', 'name': '*', 'bad': [1], 'nameRe': r'(?i)^disable', 'sev': 'Critical', 'why': 'Defender real-time component disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender\\exclusions\\', 'name': '*', 'bad': 'any', 'sev': 'High', 'why': 'Defender exclusion set by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender$', 'name': 'DisableRoutinelyTakingAction', 'bad': [1], 'sev': 'High', 'why': 'Defender waits for the user instead of removing detected threats (routine remediation off by policy)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender\\spynet$', 'name': 'SpynetReporting', 'bad': [0], 'sev': 'High', 'why': 'Cloud protection (MAPS) disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender\\spynet$', 'name': 'SubmitSamplesConsent', 'bad': [2], 'sev': 'Medium', 'why': 'Sample submission disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windowsfirewall\\(?:domainprofile|privateprofile|publicprofile|standardprofile)$', 'name': 'EnableFirewall', 'bad': [0], 'sev': 'Critical', 'why': 'Firewall profile disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\windowsupdate\\au$', 'name': 'NoAutoUpdate', 'bad': [1], 'sev': 'High', 'why': 'Automatic updates disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\windowsupdate$', 'name': 'DisableWindowsUpdateAccess', 'bad': [1], 'sev': 'High', 'why': 'Windows Update access blocked by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\system$', 'name': 'EnableSmartScreen', 'bad': [0], 'sev': 'High', 'why': 'SmartScreen disabled by policy'},
    {'keyRe': r'(?i)\\policies\\microsoft\\edge$', 'name': 'SmartScreenEnabled', 'bad': [0], 'sev': 'Medium', 'why': 'Edge SmartScreen disabled by policy'},
    # 1.33.0, https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/applicationboundencryptionenabled
    # and the policy of the same name in the source of Chromium (policy_definitions/Miscellaneous).
    {'keyRe': r'(?i)\\policies\\microsoft\\edge$', 'name': 'ApplicationBoundEncryptionEnabled', 'bad': [0], 'sev': 'Medium', 'why': 'Edge no longer ties the keys of cookies and passwords to itself, so another program of the user can take them (App-Bound Encryption off by policy)'},
    {'keyRe': r'(?i)\\policies\\google\\chrome$', 'name': 'ApplicationBoundEncryptionEnabled', 'bad': [0], 'sev': 'Medium', 'why': 'Chrome no longer ties the keys of cookies and passwords to itself, so another program of the user can take them (App-Bound Encryption off by policy)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\powershell\\scriptblocklogging$', 'name': 'EnableScriptBlockLogging', 'bad': [0], 'sev': 'Medium', 'why': 'Script block logging explicitly disabled'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\installer$', 'name': 'AlwaysInstallElevated', 'bad': [1], 'sev': 'Critical', 'why': 'MSI packages install as SYSTEM for everyone'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\installer$', 'name': 'SafeForScripting', 'bad': [1], 'sev': 'Medium', 'why': 'Web pages can run Windows Installer scripts without the security prompt'},
    # 1.33.0, https://support.microsoft.com/en-us/help/5067315: 2 turns the prompt off for the products on the list.
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\installer$', 'name': 'SecureRepairPolicy', 'bad': [2], 'sev': 'Low', 'why': 'Windows Installer repairs the products on a list without asking for an administrator (check the product codes in SecureRepairAllowlist or SecureRepairWhitelist)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\credentialsdelegation$', 'name': 'AllowDefCredentialsWhenNTLMOnly', 'bad': [1], 'sev': 'High', 'why': 'Signed-in credentials are handed to servers authenticated only with NTLM'},
    # 1.35.0 (R-550), CredSsp.admx: the rules for typed and for saved passwords. Like the one above, they let a computer that only
    # NTLM vouches for collect them, and a stand-in passes that test.
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\credentialsdelegation$', 'name': 'AllowFreshCredentialsWhenNTLMOnly', 'bad': [1], 'sev': 'Medium', 'why': 'Passwords that people type are handed to servers authenticated only with NTLM (check the list in the subkey of the same name)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\credentialsdelegation$', 'name': 'AllowSavedCredentialsWhenNTLMOnly', 'bad': [1], 'sev': 'Medium', 'why': 'Saved passwords are handed to servers authenticated only with NTLM (check the list in the subkey of the same name)'},
    # 1.35.0 (R-550): relaxing values that no check covers, each read in the policy file named here. Absent is safe for all.
    # WindowsDefender.admx (the help advises against it), Netlogon.admx, Smartcard.admx.
    {'keyRe': r'(?i)\\policies\\microsoft\\windows defender\\scan$', 'name': 'DisableHeuristics', 'bad': [1], 'sev': 'Medium', 'why': 'Defender no longer looks for unknown malware by its behaviour (heuristics off by policy)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\netlogon\\parameters$', 'name': 'AllowNT4Crypto', 'bad': [1], 'sev': 'Medium', 'why': 'The connection to the domain may use the broken encryption of Windows NT 4.0'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\smartcardcredentialprovider$', 'name': 'AllowTimeInvalidCertificates', 'bad': [1], 'sev': 'Low', 'why': 'Expired smart card certificates are offered for signing in'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\credentialsdelegation$', 'name': 'AllowDefaultCredentials', 'bad': [1], 'sev': 'Medium', 'why': 'Signed-in credentials are handed to the servers in the delegation list (check the list)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\lanmanworkstation$', 'name': 'AllowInsecureGuestAuth', 'bad': [1], 'sev': 'Medium', 'why': 'Insecure SMB guest logons allowed'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\winrm\\(?:client|service)$', 'name': 'AllowBasic', 'bad': [1], 'sev': 'Medium', 'why': 'WinRM Basic authentication allowed'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows\\winrm\\(?:client|service)$', 'name': 'AllowUnencryptedTraffic', 'bad': [1], 'sev': 'Medium', 'why': 'Unencrypted WinRM allowed'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows nt\\terminal services$', 'name': 'fAllowUnsolicited', 'bad': [1], 'sev': 'Medium', 'why': 'Unsolicited Remote Assistance allowed'},
    # 1.33.0, https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings
    {'keyRe': r'(?i)\\policies\\microsoft\\windows nt\\terminal services\\client$', 'name': 'RedirectionWarningDialogVersion', 'bad': [1], 'sev': 'Medium', 'why': 'Remote Desktop files open with the previous warning, which does not list each resource of this PC they ask for'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows nt\\printers\\pointandprint$', 'name': 'RestrictDriverInstallationToAdministrators', 'bad': [0], 'sev': 'High', 'why': 'Non-admins may install print drivers (PrintNightmare exposure)'},
    {'keyRe': r'(?i)\\policies\\microsoft\\windows nt\\printers\\pointandprint$', 'name': 'NoWarningNoElevationOnInstall', 'bad': [1], 'sev': 'High', 'why': 'Point and Print installs without elevation prompt'},
]

WMI_BENIGN = [
    {'name': 'SCM Event Log Consumer', 'class': 'NTEventLogEventConsumer'},
    {'name': 'BVTConsumer', 'class': 'CommandLineEventConsumer', 'cmdRe': r'(?i)^cscript\s+kerncap\.vbs$'},
]

LSA_DEFAULTS = {
    'Authentication Packages': ['msv1_0'],
    'Notification Packages': ['scecli', 'rassfm'],
    'Security Packages': ['', '""', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', 'msoidssp', 'credssp'],
}

# The .NET start-up values Palisade may remove from an Environment key (see ASEP below).
ENV_NAMES_RE = r'COR_PROFILER|CORECLR_PROFILER|DOTNET_PROFILER|COR_PROFILER_PATH(?:_32|_64)?|(?:CORECLR|DOTNET)_PROFILER_PATH(?:_32|_64|_ARM32|_ARM64)?|APPDOMAIN_MANAGER_ASM|DOTNET_STARTUP_HOOKS'
INV_ALLOW = [
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|RunOnceEx|Policies\\Explorer\\Run)$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\[^\\]+(?:\\[^\\]+)?$', 'nameRe': r'(?i)^debugger$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\[^\\]+$', 'nameRe': r'(?i)^(?:monitorprocess|reportingmode)$'},
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon$', 'nameRe': r'(?i)^(?:shell|userinit)$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Windows$', 'nameRe': r'(?i)^(?:appinit_dlls|loadappinit_dlls)$'},
    {'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\NetSh$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Classes\\CLSID\\\{[0-9A-Fa-f-]{36}\}\\InprocServer32$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HKCU\\Environment$', 'nameRe': r'(?i)^(?:UserInitMprLogonScript|windir|SystemRoot|' + ENV_NAMES_RE + r')$'},
    {'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment$', 'nameRe': r'(?i)^(?:' + ENV_NAMES_RE + r')$'},
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(?:RunServices|RunServicesOnce)$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\[^\\]+(?:\\Depend)?$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows$', 'nameRe': r'(?i)^(?:load|run)$'},
    {'pathRe': r'(?i)^HKCU\\(?:Software\\Policies\\Microsoft\\Windows\\)?Control Panel\\Desktop$', 'nameRe': r'(?i)^SCRNSAVE\.EXE$'},
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Office test\\Special\\Perf$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Classes\\(?:exefile|batfile|cmdfile|comfile|scrfile|piffile)\\shell\\open\\command$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Command Processor$', 'nameRe': r'(?i)^AutoRun$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Active Setup\\Installed Components\\[^\\]+$', 'nameRe': r'(?i)^StubPath$'},
    {'pathRe': r'(?i)^HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders$', 'nameRe': r'(?i)^Startup$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders$', 'nameRe': r'(?i)^Common Startup$'},
    # 1.10.0: the values of the new watched rows that Palisade may remove
    {'pathRe': r'(?i)^HK(?:LM|CU)\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System$', 'nameRe': r'(?i)^Shell$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon$', 'nameRe': r'(?i)^(?:taskman|appsetup|mpnotify|ginadll|system)$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce|RunOnceEx)$', 'nameRe': r'(?i)^.*$'},
    {'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp$', 'nameRe': r'(?i)^InitialProgram$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services$', 'nameRe': r'(?i)^InitialProgram$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows CE Services$', 'nameRe': r'(?i)^AutoStartOn(?:Connect|Disconnect)$'},
    {'pathRe': r'(?i)^HKLM\\SYSTEM\\CurrentControlSet\\Control\\BootVerificationProgram$', 'nameRe': r'(?i)^ImagePath$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\AeDebug$', 'nameRe': r'(?i)^Debugger$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\Hangs$', 'nameRe': r'(?i)^(?:Debugger|ReflectDebugger)$'},
    {'pathRe': r'(?i)^HKLM\\SOFTWARE\\(?:WOW6432Node\\)?Microsoft\\\.NETFramework$', 'nameRe': r'(?i)^DbgManagedDebugger$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Classes\\(?:mscfile|ms-settings|htafile|jsfile|jsefile|vbsfile|vbefile|wsffile|wshfile|regfile)\\shell\\open\\command$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Classes\\\.(?:exe|com|bat|cmd|scr|pif)$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HKCU\\Software\\(?:Policies\\)?Microsoft\\Office\\1[456]\.0\\Outlook\\WebView\\[^\\]+$', 'nameRe': r'(?i)^URL$'},
    # 1.21.0: packaged app debuggers
    {'pathRe': r'(?i)^HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\PackagedAppXDebug\\[^\\]+$', 'nameRe': r'(?i)^$'},
    {'pathRe': r'(?i)^HKCU\\Software\\Classes\\ActivatableClasses\\Package\\[^\\]+\\DebugInformation\\[^\\]+$', 'nameRe': r'(?i)^DebugPath$'},
]

# Autostart locations that are empty, or hold one known content, on a stock Windows. Anything else found there is
# listed, and flagged by the rule of its entry: these are the places that "normally should not be there".
# docs/RESEARCH-1.5.md has the table with the technique, the reported use and the source of each one.
#   keys      registry keys read (HKCU is the console user's hive, as everywhere in Palisade)
#   mode      value: the values "names" of each key ('' is the default value)
#             values: every value of each key
#             subkeys: the values "names" of every subkey of each key
#             subvalues: every value of every subkey (and of its subkey "deep", when the entry names one)
#             special: read by code of its own in src/60_inventory.ps1; the entry holds its texts and its rule
#   kind      cmd: the data is a command line; dll: the path of a DLL; path: a folder or a data file (not code,
#             so no signature); clsid: a COM class id or ProgID; text: a name that is not a path
#   split     the data is a list with this separator; the first part that is not empty is the program
#   trust     none: any content is flagged
#             windows: a target signed as a Windows component that scores below 15 is expected and not flagged
#             signed: any validly signed target that scores below 15 is not flagged at "sev"; when the entry has
#                     "sevSigned", one that is not a Windows component is still flagged, at that lower severity
#   sev       severity of a flagged item; "sevWritable" replaces it when the target is in a folder users can write
#   normalRe  expanded content that is the Windows default: skipped without being listed. normalRawRe is the same
#             for the content as stored, with its %VARIABLES%: right wherever the profile folders are
#   skipSubRe subkeys that are not read (a registration Windows makes itself)
#   stock     for mode subkeys: {key, data} pairs, what Windows itself stores in one subkey (the data as stored, case
#             aside) without naming a program that a signature could vouch for. Skipped without being listed in that
#             subkey only: the same data anywhere else is judged like any other
#   act       remove: Palisade offers to remove the value (journaled; every such value passes INV_ALLOW)
#             reset: Palisade offers to write "reset" back; none: listed with a note on how it is removed
#   check     the inventory check the item is reported under
ENV_KEYS = [r'HKCU\Environment', r'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment']
CV = r'SOFTWARE\Microsoft\Windows\CurrentVersion'
NTCV = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
# The profile folder is one name, and not "." or "..": a path that climbs out of Users is not the default.
USER_STARTUP_RE = r'(?i)^[a-z]:\\Users\\(?!\.{1,2}\\)[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$'
COMMON_STARTUP_RE = r'(?i)^[a-z]:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$'
PROFILER_PATH_NAMES = ['COR_PROFILER_PATH', 'COR_PROFILER_PATH_32', 'COR_PROFILER_PATH_64'] + \
                      [p + s for p in ('CORECLR_PROFILER_PATH', 'DOTNET_PROFILER_PATH') for s in ('', '_32', '_64', '_ARM32', '_ARM64')]

ASEP = [
    {'id': 'logonscript', 'label': 'Logon script', 'keys': [r'HKCU\Environment'], 'mode': 'value', 'names': ['UserInitMprLogonScript'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1037.001', 'check': 'PERS-ASEP',
     'why': 'A logon script is set for this user (UserInitMprLogonScript); Windows sets none',
     'ref': 'https://attack.mitre.org/techniques/T1037/001/'},
    {'id': 'activesetup', 'label': 'Active Setup', 'mode': 'subkeys', 'names': ['StubPath'],
     'keys': ['HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components', 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Active Setup\\Installed Components'],
     'kind': 'cmd', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'remove', 'attack': 'T1547.014', 'check': 'PERS-ASEP',
     # Read on Windows 10 22H2 (build 19045): Themes Setup and Windows Desktop Update hold these, which name no program.
     'stock': [{'key': r'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{2C7339CF-2B09-4501-B3F3-F3508C9228ED}', 'data': '/UserInstall'},
               {'key': r'HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{89820200-ECBD-11cf-8B85-00AA005B4340}', 'data': 'U'}],
     'why': 'Active Setup runs this command once for each user at sign-in, and it is not a plainly signed program',
     'ref': 'https://attack.mitre.org/techniques/T1547/014/'},
    {'id': 'runonceex', 'label': 'RunOnceEx', 'mode': 'subvalues', 'names': [], 'deep': 'Depend', 'split': '|',
     'keys': ['HKLM\\' + CV + '\\RunOnceEx', 'HKCU\\' + CV + '\\RunOnceEx', 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'why': 'An entry in RunOnceEx, a key Windows has not created by default since Vista; it runs at the next sign-in',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'runservices', 'label': 'RunServices', 'mode': 'values', 'names': [],
     'keys': [h + '\\' + CV + '\\' + k for h in ('HKLM', 'HKCU') for k in ('RunServices', 'RunServicesOnce')],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'why': 'An entry in a RunServices key, which current Windows does not use',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'winini', 'label': 'Legacy start value', 'keys': ['HKCU\\' + NTCV + '\\Windows'], 'mode': 'value', 'names': ['Load', 'Run'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'why': 'The legacy "load" and "run" values start programs at sign-in; both are empty on a stock Windows',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'userstartup', 'label': 'Startup folder location', 'keys': ['HKCU\\' + CV + '\\Explorer\\User Shell Folders'], 'mode': 'value', 'names': ['Startup'],
     'kind': 'path', 'trust': 'none', 'sev': 'Medium', 'act': 'reset', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'reset': {'type': 'ExpandString', 'data': r'%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'},
     'normalRe': USER_STARTUP_RE, 'normalRawRe': r'(?i)^(?:%USERPROFILE%\\AppData\\Roaming|%APPDATA%)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$',
     'why': 'The Startup folder of this user points somewhere other than the Start Menu (expected only with folder redirection)',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'userstartuplegacy', 'label': 'Startup folder location (legacy value)', 'keys': ['HKCU\\' + CV + '\\Explorer\\Shell Folders'], 'mode': 'value', 'names': ['Startup'],
     'kind': 'path', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'normalRe': USER_STARTUP_RE,
     'why': 'The Startup folder of this user points somewhere other than the Start Menu (expected only with folder redirection)',
     'note': 'Windows writes this value again from "User Shell Folders" at sign-in, so that is the value to put right.',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'commonstartup', 'label': 'Startup folder location (all users)', 'keys': ['HKLM\\' + CV + '\\Explorer\\User Shell Folders'], 'mode': 'value', 'names': ['Common Startup'],
     'kind': 'path', 'trust': 'none', 'sev': 'High', 'act': 'reset', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'reset': {'type': 'ExpandString', 'data': r'%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup'},
     'normalRe': COMMON_STARTUP_RE, 'normalRawRe': r'(?i)^(?:%ProgramData%|%ALLUSERSPROFILE%)\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\?$',
     'why': 'The Startup folder for all users points somewhere other than the Start Menu',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'commonstartuplegacy', 'label': 'Startup folder location (all users, legacy value)', 'keys': ['HKLM\\' + CV + '\\Explorer\\Shell Folders'], 'mode': 'value', 'names': ['Common Startup'],
     'kind': 'path', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'normalRe': COMMON_STARTUP_RE,
     'why': 'The Startup folder for all users points somewhere other than the Start Menu',
     'note': 'Windows writes this value again from "User Shell Folders" at sign-in, so that is the value to put right.',
     'ref': 'https://attack.mitre.org/techniques/T1547/001/'},
    {'id': 'screensaver', 'label': 'Screen saver', 'mode': 'value', 'names': ['SCRNSAVE.EXE'],
     'keys': [r'HKCU\Control Panel\Desktop', r'HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop'],
     'kind': 'cmd', 'trust': 'windows', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'remove', 'attack': 'T1546.002', 'check': 'PERS-ASEP',
     'why': 'The screen saver is a program that is not a Windows component; it runs whenever this user is idle',
     'ref': 'https://attack.mitre.org/techniques/T1546/002/'},
    {'id': 'officetest', 'label': 'Office test DLL', 'mode': 'value', 'names': [''],
     'keys': [r'HKCU\Software\Microsoft\Office test\Special\Perf', r'HKLM\SOFTWARE\Microsoft\Office test\Special\Perf', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Office test\Special\Perf'],
     'kind': 'dll', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1137.002', 'check': 'PERS-ASEP',
     'why': 'A DLL is registered under the "Office test" key, which no Office installation creates; every Office program loads it at start',
     'ref': 'https://attack.mitre.org/techniques/T1137/002/'},
    {'id': 'dotnetprofiler', 'label': '.NET profiler', 'keys': ENV_KEYS, 'mode': 'value', 'names': PROFILER_PATH_NAMES,
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'remove', 'attack': 'T1574.012', 'check': 'PERS-ASEP',
     'why': 'A profiler DLL is set for every .NET process of this scope (expected only with monitoring or profiling software)',
     'ref': 'https://attack.mitre.org/techniques/T1574/012/'},
    {'id': 'dotnetprofilerclass', 'label': '.NET profiler class', 'keys': ENV_KEYS, 'mode': 'value', 'names': ['COR_PROFILER', 'CORECLR_PROFILER', 'DOTNET_PROFILER'],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'remove', 'attack': 'T1574.012', 'check': 'PERS-ASEP',
     'why': 'A profiler class is set for every .NET process of this scope (expected only with monitoring or profiling software)',
     'ref': 'https://attack.mitre.org/techniques/T1574/012/'},
    {'id': 'appdomainmanager', 'label': '.NET application domain manager', 'keys': ENV_KEYS, 'mode': 'value', 'names': ['APPDOMAIN_MANAGER_ASM'],
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1574.014', 'check': 'PERS-ASEP',
     'why': 'An assembly is named as application domain manager for every .NET Framework process of this scope, which loads it at start',
     'ref': 'https://learn.microsoft.com/en-us/dotnet/api/system.appdomainmanager'},
] + [
    {'id': 'fileassoc-' + h, 'label': 'Per-user command for ' + what, 'keys': ['HKCU\\Software\\Classes\\' + h + '\\shell\\open\\command'], 'mode': 'value', 'names': [''],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546.001', 'check': 'PERS-ASEP',
     'normalRe': r'(?i)^"%1"\s+%\*$',
     'why': 'This user has a command of their own for opening ' + what + ', so it runs in place of, or before, every one of them',
     'ref': 'https://attack.mitre.org/techniques/T1546/001/'}
    for h, what in (('exefile', '.exe programs'), ('batfile', '.bat scripts'), ('cmdfile', '.cmd scripts'), ('comfile', '.com programs'),
                    ('scrfile', '.scr screen savers'), ('piffile', '.pif shortcuts'))
] + [
    {'id': 'winlogonnotify', 'label': 'Winlogon notification package', 'mode': 'subkeys', 'names': ['DllName'],
     'keys': ['HKLM\\' + NTCV + '\\Winlogon\\Notify', 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'Medium', 'act': 'none', 'attack': 'T1547.004', 'check': 'PERS-WINLOGON',
     'why': 'A Winlogon notification package is registered; Windows has not loaded these since Vista, so it is left over from old software or from an attempt',
     'note': 'Windows 10 and 11 do not load this DLL. Delete its key in Registry Editor once you know where it came from.',
     'ref': 'https://attack.mitre.org/techniques/T1547/004/'},
    {'id': 'userinituser', 'label': 'Per-user Winlogon Userinit', 'keys': ['HKCU\\' + NTCV + '\\Winlogon'], 'mode': 'value', 'names': ['Userinit'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547.004', 'check': 'PERS-WINLOGON',
     'why': 'This user has a Winlogon Userinit value of their own; Windows sets it for the computer only',
     'ref': 'https://attack.mitre.org/techniques/T1547/004/'},
    {'id': 'cmdautorun', 'label': 'Command Processor AutoRun', 'mode': 'value', 'names': ['AutoRun'],
     'keys': [r'HKLM\SOFTWARE\Microsoft\Command Processor', r'HKCU\Software\Microsoft\Command Processor', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Command Processor'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A command runs every time cmd.exe starts (expected only with shell add-ons such as clink or conda)',
     'ref': ''},
    {'id': 'appshim', 'label': 'Application compatibility database', 'keys': ['HKLM\\' + NTCV + '\\AppCompatFlags\\InstalledSDB'], 'mode': 'subkeys', 'names': ['DatabasePath'],
     'kind': 'path', 'trust': 'none', 'sev': 'Low', 'act': 'none', 'attack': 'T1546.011', 'check': 'PERS-ASEP',
     'skipSubRe': r'(?i)^\{22221111-1111-1111-1111-111111111111\}$',
     'why': 'A custom compatibility (shim) database is installed; it can change how the programs it names start, including patching code into them',
     'note': 'Some business software and IT departments install compatibility fixes this way, and so did the FIN7 group. Check what installed it. It is removed under Installed apps in Settings when it is listed there, or by an administrator with sdbinst.exe -u and the path shown.',
     'ref': 'https://attack.mitre.org/techniques/T1546/011/'},
    {'id': 'netprovider', 'label': 'Network provider', 'keys': [r'HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'], 'mode': 'special', 'names': ['ProviderOrder'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1556.008', 'check': 'PERS-ASEP',
     'why': 'A network provider that is not part of Windows is registered; Windows hands every provider the name and password of each user who signs in',
     'note': 'Expected for some VPN, single sign-on and virtual machine software. It is removed by uninstalling that product; by hand, its name is taken out of ProviderOrder and its service key deleted.',
     'ref': 'https://attack.mitre.org/techniques/T1556/008/'},
]
# ---------------------------------------------------------------------------------------------------------------
# 1.10.0: the rest of the places where Windows starts a program or loads a DLL by itself, measured against the
# autostart categories of Sysinternals Autoruns (docs/RESEARCH-1.10.md has the table, the default of each place
# and where that default comes from). Three expectations:
#   empty on a default Windows             trust none: whatever is there is listed and flagged
#   one fixed value on a default Windows   normalRe is that value; anything else is flagged
#   a set of entries that ship with Windows   trust windows or signed, with "hideStock": the entries that are
#                                          Windows components are not listed, the rest is
# More fields:
#   mode subsubkeys   the values "names" of every subkey of every subkey (Group Policy scripts: GPO, then script)
#   deep              with mode subkeys: the values "names" are also read in this subkey of every subkey
#   datum             what the content is. data (default): the data of the value. name: the name of the value
#                     (lists of class ids written as value names). key: the name of the subkey. keyor: the default
#                     value of the subkey when it is a class id, else the name of the subkey (shell handlers)
#   each              the data is a list with these separator characters; every element is judged on its own
#   skipNameRe        value names that are not read
#   packed            the value is a Winsock catalog entry: the content is the DLL path at its start
#   missingOk         content that names a file that is not there is not flagged, wherever the file would be
#   hideStock         unflagged content that is a Windows component, names no file, or names a missing file in a
#                     folder only administrators write to, is not listed
#   bare              system: a bare DLL name stands for the file of that name in the system folder (in a key of the
#                     computer only; in a key of the user it stays an unknown file)
#   signedAnywhere    for a validly signed target, lying in the user profile does not count against it
#   dllValue          with mode subkeys and kind cmd: when the subkey also holds this value, it names the DLL that
#                     runs (a bare name stands for the file in the system folder) and the value read names a
#                     function in it; the DLL is judged, as kind dll. Without it the value read is the command
# 1.21.0:
#   onlySubRe         with a mode that reads subkeys: only the subkeys of the first level whose name matches are read
#                     (the per-user classes of packaged apps among all the per-user classes)
#   deepOnly          with deep: only the subkey deep of every subkey is read, not the subkey itself (where the
#                     subkey itself holds a value of the same name that is not a command, as a class's display name)
#   deep              may name a subkey below a subkey (Shell\open\command)
#   mid               with mode subsubkeys: the second level is read in this subkey of every subkey
#                     (Package\<package>\DebugInformation\<application>)
#   mode tree, depth  the values "names" of the key and of every key below it, down to depth levels (1 to 4), breadth first;
#                     for places whose layout the program that reads them leaves open (provisioning commands)
CCS = r'HKLM\SYSTEM\CurrentControlSet'
SESSMGR = CCS + r'\Control\Session Manager'
EXPLORER = 'HKLM\\' + CV + '\\Explorer'
WOWCV = r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion'
WOWNTCV = r'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion'
IFEO_KEYS = ['HKLM\\' + NTCV + '\\Image File Execution Options', 'HKLM\\' + WOWNTCV + '\\Image File Execution Options']
TSI = 'HKLM\\' + NTCV + '\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion'
OFFICE_VERSIONS = ('16.0', '15.0', '14.0')
OFFICE_ADDIN_APPS = ('Word', 'Excel', 'PowerPoint', 'Outlook', 'Access', 'OneNote', 'Visio', 'MS Project', 'Publisher')
NOTE_PRODUCT = 'It is removed by uninstalling the product that registered it. By hand, its entry is deleted in Registry Editor at the location shown.'
NOTE_ABSENT = 'A default Windows has no such value. Delete it in Registry Editor at the location shown once you know what set it.'
CM, PS, DD = 'ContextMenuHandlers', 'PropertySheetHandlers', 'DragDropHandlers'
HANDLER_SETS = (('*', (CM, PS)), ('AllFilesystemObjects', (CM, PS, DD)), ('Directory', (CM, PS, DD, 'CopyHookHandlers')),
                ('Directory\\Background', (CM,)), ('Folder', (CM, PS, DD, 'ColumnHandlers')), ('Drive', (CM, PS, DD)), ('lnkfile', (CM,)))
SIP_FUNCS = ('CryptSIPDllCreateIndirectData', 'CryptSIPDllGetSignedDataMsg', 'CryptSIPDllIsMyFileType', 'CryptSIPDllIsMyFileType2',
             'CryptSIPDllPutSignedDataMsg', 'CryptSIPDllRemoveSignedDataMsg', 'CryptSIPDllVerifyIndirectData')
TRUST_STEPS = ('Certificate', 'CertCheck', 'Cleanup', 'DiagnosticPolicy', 'FinalPolicy', 'Initialization', 'Message', 'Signature')
CRYPT_ROOTS = (r'HKLM\SOFTWARE\Microsoft\Cryptography', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Cryptography')

ASEP += [
    # ---- Logon
    {'id': 'policyshell', 'label': 'Shell set by policy', 'keys': ['HKCU\\' + CV + '\\Policies\\System', 'HKLM\\' + CV + '\\Policies\\System'], 'mode': 'value', 'names': ['Shell'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547.004', 'check': 'PERS-WINLOGON',
     'why': 'A program is set as the shell by policy ("Custom user interface"), so it starts at sign-in in place of Explorer; a default Windows sets none',
     'ref': ''},
    {'id': 'winlogonextra', 'label': 'Winlogon start value', 'keys': ['HKLM\\' + NTCV + '\\Winlogon'], 'mode': 'value', 'names': ['Taskman', 'AppSetup', 'mpnotify', 'GinaDLL', 'System'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547.004', 'check': 'PERS-WINLOGON',
     'why': 'A Winlogon value that a default Windows does not have names a program or DLL for the sign-in sequence',
     'ref': ''},
    {'id': 'winlogonvmapplet', 'label': 'Winlogon page file helper', 'keys': ['HKLM\\' + NTCV + '\\Winlogon'], 'mode': 'value', 'names': ['VmApplet'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1547.004', 'check': 'PERS-WINLOGON',
     'normalRe': r'(?i)^SystemPropertiesPerformance\.exe\s+/pagefile$',
     'why': 'The program Winlogon starts to set up the page file is not the one Windows sets',
     'note': 'The default is "SystemPropertiesPerformance.exe /pagefile". Write it back in Registry Editor once you know what changed it.',
     'ref': ''},
    {'id': 'tsrunkeys', 'label': 'Terminal Server install-mode Run entry', 'keys': [TSI + '\\Run', TSI + '\\RunOnce', TSI + '\\RunOnceEx'], 'mode': 'values', 'names': [],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'why': 'An entry in a Run key under "Terminal Server\\Install", which a default Windows leaves empty',
     'ref': ''},
    {'id': 'rdpinitial', 'label': 'Remote Desktop start program', 'mode': 'value', 'names': ['InitialProgram'],
     'keys': [CCS + r'\Control\Terminal Server\WinStations\RDP-Tcp', r'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547', 'check': 'PERS-ASEP',
     'why': 'A program is set to start in every Remote Desktop session; the default is none',
     'ref': ''},
    {'id': 'rdpstartup', 'label': 'Remote Desktop session program', 'keys': [CCS + r'\Control\Terminal Server\Wds\rdpwd'], 'mode': 'value', 'names': ['StartupPrograms'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1547.001', 'check': 'PERS-ASEP', 'each': ',',
     'normalRe': r'(?i)^rdpclip(?:\.exe)?$',
     'why': 'A program other than the clipboard helper is started in every Remote Desktop session',
     'note': 'The default is "rdpclip". Write it back in Registry Editor once you know what changed it.',
     'ref': ''},
    # 1.35.0 (R-539): no program of Windows 11 26H2 (26300) holds the name of RunServices, GinaDLL, AutoStartOnConnect,
    # ServiceControlManagerExtension, SharedTaskScheduler, LangBarAddin, Fax\Device Providers, Font Drivers or ReflectDebugger, so
    # nothing there starts what they name. Older releases were not looked at, so the rows stay, and their text says it.
    {'id': 'wincestart', 'label': 'Device connection program', 'mode': 'value', 'names': ['AutoStartOnConnect', 'AutoStartOnDisconnect'],
     'keys': [r'HKLM\SOFTWARE\Microsoft\Windows CE Services', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows CE Services'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A program is set to start when a mobile device connects or disconnects; a default Windows has no such value; no program of Windows 11 26H2 reads it any more',
     'ref': ''},
    {'id': 'gpscripts', 'label': 'Group Policy script', 'mode': 'subsubkeys', 'names': ['Script'],
     'keys': ['HKLM\\' + CV + '\\Group Policy\\Scripts\\Startup', 'HKLM\\' + CV + '\\Group Policy\\Scripts\\Shutdown',
              'HKCU\\' + CV + '\\Group Policy\\Scripts\\Logon', 'HKCU\\' + CV + '\\Group Policy\\Scripts\\Logoff',
              r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System\Scripts\Startup', r'HKLM\SOFTWARE\Policies\Microsoft\Windows\System\Scripts\Shutdown',
              r'HKCU\Software\Policies\Microsoft\Windows\System\Scripts\Logon', r'HKCU\Software\Policies\Microsoft\Windows\System\Scripts\Logoff'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1037.001', 'check': 'PERS-ASEP',
     'why': 'Group Policy runs this script at startup, shutdown, sign-in or sign-out (expected on a PC whose organisation deploys scripts)',
     'note': 'Scripts are assigned in the Local Group Policy Editor (Windows Settings, Scripts) or by the policy of a domain. Remove the script there.',
     'ref': ''},
    # ---- Boot execute
    {'id': 'bootverify', 'label': 'Boot verification program', 'keys': [CCS + r'\Control\BootVerificationProgram'], 'mode': 'value', 'names': ['ImagePath'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1547.001', 'check': 'PERS-ASEP',
     'why': 'A boot verification program is set; the service manager starts it at every boot, and a default Windows has none',
     'ref': 'https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.001/T1547.001.md'},
    {'id': 'scmextension', 'label': 'Service manager extension', 'keys': [CCS + r'\Control'], 'mode': 'value', 'names': ['ServiceControlManagerExtension'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-ASEP', 'bare': 'system', 'hideStock': True,
     'why': 'A DLL that is not a Windows component is named as an extension of the service manager, which loads it at boot; no program of Windows 11 26H2 reads it any more',
     'note': 'Windows names its own extension here on some versions. Remove an added one in Registry Editor once you know what set it.', 'ref': ''},
    {'id': 'setupcmdline', 'label': 'Setup phase command', 'keys': [r'HKLM\SYSTEM\Setup'], 'mode': 'value', 'names': ['CmdLine'],
     'kind': 'cmd', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-ASEP',
     'why': 'A command that is not a Windows program is set to run in the setup phase of the next boot, before anyone signs in',
     'note': 'The value is empty except while Windows is being installed, upgraded or reset. Outside of that, clear it in Registry Editor and set SetupType to 0.',
     'ref': ''},
    # 1.24.0: SafeBoot AlternateShell left this list: Get-PlHideEarlyBoot (src/61_hiding.ps1) judges it under
    # PERS-EARLYBOOT, with an action that writes cmd.exe back, and one place is one check (ASEP_EXTRA x-safebootshell).
    # ---- Image hijacks
    {'id': 'aedebug', 'label': 'Crash debugger', 'keys': ['HKLM\\' + NTCV + '\\AeDebug', 'HKLM\\' + WOWNTCV + '\\AeDebug'], 'mode': 'value', 'names': ['Debugger'],
     'kind': 'cmd', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A program that is not validly signed is registered to start whenever a program crashes',
     'ref': 'https://learn.microsoft.com/en-us/windows/win32/debug/configuring-automatic-debugging'},
    {'id': 'werdebugger', 'label': 'Error Reporting debugger', 'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs'], 'mode': 'value', 'names': ['Debugger', 'ReflectDebugger'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A debugger is set for Windows Error Reporting, which starts it when asked to debug a process; a default Windows has none',
     'ref': ''},
    # 1.35.0 (R-538): WerFault.exe loads the DLLs of this list when a program crashes that registered one of them itself
    # (WerRegisterRuntimeExceptionModule, Microsoft Learn; WerFault.exe and faultrep.dll of Windows 11 26H2 hold the name of the
    # key). An entry alone starts nothing, so an unsigned one is Medium. A stock 26H2 lists DLLs of Windows, .NET, Edge and
    # Copilot, all validly signed. The list of the user is a row of its own: apps that updated leave entries for files that
    # are gone (this test PC has one below AppData), and who could put a file there can add an entry as well.
    {'id': 'wermodule', 'label': 'Crash helper DLL', 'mode': 'values', 'names': [], 'datum': 'name',
     'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A DLL that is not validly signed is on the list of those that Windows Error Reporting may load when a program crashes',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werregisterruntimeexceptionmodule'},
    {'id': 'wermoduleuser', 'label': 'Crash helper DLL (user)', 'mode': 'values', 'names': [], 'datum': 'name',
     'keys': [r'HKCU\SOFTWARE\Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True, 'missingOk': True,
     'why': 'A DLL that is not validly signed is on the list of those that Windows Error Reporting may load when a program of this user crashes',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werregisterruntimeexceptionmodule'},
    # 1.35.0 (R-559): five places the table lacked. For each: what the page or policy file says, and what Windows 11 26H2 holds.
    # Control Panel items: How to register DLL Control Panel items (Microsoft Learn); every value names a DLL that the Control
    # Panel loads. 26H2 has subkeys there and no values.
    {'id': 'cplitem', 'label': 'Control Panel item', 'mode': 'values', 'names': [],
     'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\Cpls', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Control Panel\Cpls',
              r'HKCU\Software\Microsoft\Windows\CurrentVersion\Control Panel\Cpls'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1218.002', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A Control Panel item that is not validly signed is registered; Windows loads it whenever the Control Panel opens',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/shell/how-to-register-dll-control-panel-item-registration-'},
    # Event Viewer: EventViewer.admx (MicrosoftRedirectionProgram starts for the link in an event). On 26H2 the value of the
    # PC is there and empty, and the policy is not set.
    {'id': 'eventviewerlink', 'label': 'Event Viewer help program', 'mode': 'value', 'names': ['MicrosoftRedirectionProgram'],
     'keys': [r'HKLM\SOFTWARE\Policies\Microsoft\EventViewer', 'HKLM\\' + NTCV + r'\Event Viewer'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'The help link in an event of Event Viewer, which administrators mostly open elevated, starts this program',
     'note': 'A default Windows has the value under Windows NT\\CurrentVersion\\Event Viewer and leaves it empty. Empty it in Registry Editor at the location shown once you know what set it.', 'ref': ''},
    # EAP methods (802.1X, VPN): EAP peer method registry keys (Microsoft Learn). The key of RasMan, where PEAP, EAP-TLS and
    # MS-CHAPv2 stand, is on no page that was found: read on 26H2, INFERENCE. All DLLs there are part of Windows.
    {'id': 'eapmethod', 'label': 'Network sign-in method', 'mode': 'tree', 'depth': 4, 'names': ['PeerDllPath', 'PeerConfigUIPath', 'PeerIdentityPath', 'PeerInteractiveUIPath'],
     'keys': [CCS + r'\Services\EapHost\Methods'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1556', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A sign-in method for networks (802.1X, VPN) that is not part of Windows is registered; its DLL receives what people type to sign in to the network',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/eaphost/eap-peer-method-registry-keys'},
    {'id': 'raseapmethod', 'label': 'Remote access sign-in method', 'mode': 'tree', 'depth': 1, 'names': ['Path', 'ConfigUiPath', 'IdentityPath', 'InteractiveUIPath'],
     'keys': [CCS + r'\Services\RasMan\PPP\EAP'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1556', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A sign-in method for VPN and dial-up that is not part of Windows is registered; its DLL receives what people type to sign in',
     'note': NOTE_PRODUCT, 'ref': ''},
    # Disk Cleanup: Creating a disk cleanup handler (Microsoft Learn): the default value is the class whose DLL cleanmgr.exe
    # loads, elevated where the PC cleans itself up. 26H2 has 32 handlers, all with DLLs in System32.
    {'id': 'cleanuphandler', 'label': 'Disk Cleanup handler', 'mode': 'subkeys', 'names': [''],
     'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches'],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'Disk Cleanup loads this DLL, which is not validly signed, to clean up its part of the disk',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/lwef/disk-cleanup'},
    {'id': 'cleanupcommand', 'label': 'Disk Cleanup command', 'mode': 'subkeys', 'names': ['CleanupString', 'PreCleanupString'],
     'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches'],
     'kind': 'cmd', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'Disk Cleanup starts this command, whose program is not validly signed, before or after it cleans up',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/lwef/disk-cleanup'},
    # Sub-authentication packages of NTLM: Msv1_0SubAuthenticationRoutine (Microsoft Learn) says that a DLL is registered and not
    # where; the place was read on 26H2, which holds Auth132 = IISSUBA there and no such file (it came with IIS): INFERENCE.
    {'id': 'subauth', 'label': 'NTLM sub-authentication package', 'mode': 'values', 'names': [], 'skipNameRe': r'(?i)^(?!auth\d{1,3}$)',
     'keys': [CCS + r'\Control\Lsa\MSV1_0'], 'normalRe': r'(?i)^iissuba(?:\.dll)?$',
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1556', 'check': 'PERS-ASEP', 'bare': 'system',
     'why': 'A sub-authentication package that is not part of Windows is registered; the Local Security Authority loads it and lets it decide on sign-ins',
     'note': NOTE_ABSENT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/api/subauth/nf-subauth-msv1_0subauthenticationroutine'},
    {'id': 'dbgmanaged', 'label': '.NET crash debugger', 'keys': [r'HKLM\SOFTWARE\Microsoft\.NETFramework', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework'], 'mode': 'value', 'names': ['DbgManagedDebugger'],
     'kind': 'cmd', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A program that is not validly signed is registered to start whenever a .NET program fails',
     'ref': ''},
    {'id': 'ifeoverifier', 'label': 'Verifier DLL', 'keys': IFEO_KEYS, 'mode': 'subkeys', 'names': ['VerifierDlls'],
     'kind': 'text', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1546.012', 'check': 'PERS-ASEP',
     'why': 'A verifier DLL is set for this program, so Windows loads the DLL into it at every start (expected only where Application Verifier is used to test it)',
     'note': 'Application Verifier sets this value for a program under test and removes it again. By hand, delete the value in Registry Editor at the location shown.',
     'ref': ''},
    {'id': 'classcmd-user', 'label': 'Per-user command for a Windows file type', 'mode': 'value', 'names': [''],
     'keys': ['HKCU\\Software\\Classes\\' + h + '\\shell\\open\\command'
              for h in ('mscfile', 'ms-settings', 'htafile', 'jsfile', 'jsefile', 'vbsfile', 'vbefile', 'wsffile', 'wshfile', 'regfile')],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546.001', 'check': 'PERS-ASEP',
     'why': 'This user has a command of their own for a file or link type that Windows handles itself, so it runs in place of the Windows program',
     'ref': ''},
    {'id': 'classcmd-machine', 'label': 'Command for program files', 'mode': 'value', 'names': [''],
     'keys': ['HKLM\\SOFTWARE\\Classes\\' + h + '\\shell\\open\\command' for h in ('exefile', 'batfile', 'cmdfile', 'comfile', 'piffile', 'scrfile')],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1546.001', 'check': 'PERS-ASEP',
     'normalRe': r'(?i)^"%1"\s+(?:%\*|/S)$',
     'why': 'The command Windows uses to start this kind of program was changed for all users, so another program runs in place of, or before, every one of them',
     'note': 'The default is "%1" %* (for scrfile it is "%1" /S). Write it back in Registry Editor once you know what changed it.',
     'ref': ''},
    {'id': 'extclass-user', 'label': 'Per-user class for a program file type', 'mode': 'value', 'names': [''],
     'keys': ['HKCU\\Software\\Classes\\' + e for e in ('.exe', '.com', '.bat', '.cmd', '.scr', '.pif')],
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546.001', 'check': 'PERS-ASEP',
     'why': 'This user maps a program file type to a class of their own, so opening such a file runs whatever that class says',
     'ref': ''},
    {'id': 'extclass-machine', 'label': 'Class of a program file type', 'mode': 'value', 'names': [''],
     'keys': ['HKLM\\SOFTWARE\\Classes\\' + e for e in ('.exe', '.com', '.bat', '.cmd', '.scr', '.pif')],
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1546.001', 'check': 'PERS-ASEP',
     'normalRe': r'(?i)^(?:exe|com|bat|cmd|scr|pif)file$',
     'why': 'A program file type is mapped to a class other than the Windows one for all users',
     'note': 'The defaults are exefile, comfile, batfile, cmdfile, scrfile and piffile. Write the right one back in Registry Editor once you know what changed it.',
     'ref': ''},
    {'id': 'userenvhijack', 'label': 'Per-user system folder variable', 'keys': [r'HKCU\Environment'], 'mode': 'value', 'names': ['windir', 'SystemRoot'],
     'kind': 'path', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1574.007', 'check': 'PERS-ASEP',
     'why': 'This user has a windir or SystemRoot variable of their own, which redirects every task and program started through that variable; Windows sets neither for a user',
     'ref': ''},
    {'id': 'dotnetstartuphook', 'label': '.NET start-up hook', 'keys': ENV_KEYS, 'mode': 'value', 'names': ['DOTNET_STARTUP_HOOKS'],
     'kind': 'text', 'trust': 'none', 'sev': 'Medium', 'act': 'remove', 'attack': 'T1574.012', 'check': 'PERS-ASEP',
     'why': 'An assembly is set to load first in every .NET process of this scope (expected only with monitoring software)',
     'ref': ''},
    # ---- Known DLLs
    {'id': 'knowndlls', 'label': 'Known DLL', 'keys': [SESSMGR + r'\KnownDLLs'], 'mode': 'values', 'names': [],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1574.001', 'check': 'PERS-ASEP',
     'skipNameRe': r'(?i)^DllDirectory(?:32)?$', 'hideStock': True, 'bare': 'system',
     'why': 'An entry of the known DLL list names a file that is not a Windows component; every program loads known DLLs from the system folder',
     'note': 'The list is part of Windows. Remove an added entry in Registry Editor once you know what set it; changes apply after a restart.',
     'ref': ''},
    {'id': 'excludeknown', 'label': 'Known DLL exclusion', 'keys': [SESSMGR], 'mode': 'value', 'names': ['ExcludeFromKnownDlls'],
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1574.001', 'check': 'PERS-ASEP',
     'why': 'System DLLs are taken out of the known list, so each program looks for them in its own folder first',
     'note': NOTE_ABSENT, 'ref': ''},
    # ---- Winlogon and sign-in
    {'id': 'credprovider', 'label': 'Credential provider', 'mode': 'subkeys', 'names': [''], 'datum': 'key',
     'keys': ['HKLM\\' + CV + '\\Authentication\\' + k for k in ('Credential Providers', 'Credential Provider Filters', 'PLAP Providers')],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1556', 'check': 'PERS-WINLOGON', 'hideStock': True,
     'why': 'A credential provider that is not part of Windows is registered; the sign-in screen loads it and hands it what users type',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'gpextension', 'label': 'Group Policy extension', 'keys': ['HKLM\\' + NTCV + '\\Winlogon\\GPExtensions'], 'mode': 'subkeys', 'names': ['DllName'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-WINLOGON', 'hideStock': True, 'bare': 'system',
     'why': 'A Group Policy extension that is not part of Windows is registered; the policy service loads it at every policy refresh',
     'note': NOTE_PRODUCT, 'ref': ''},
    # ---- LSA
    {'id': 'securityproviders', 'label': 'Security provider', 'keys': [CCS + r'\Control\SecurityProviders'], 'mode': 'value', 'names': ['SecurityProviders'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547.005', 'check': 'PERS-ASEP', 'each': ', ', 'hideStock': True, 'bare': 'system',
     'why': 'The list of security providers names a DLL that is not a Windows component',
     'note': 'The default is "credssp.dll". Take the added name out of the list in Registry Editor once you know what set it.',
     'ref': ''},
    {'id': 'lsaextension', 'label': 'LSA extension', 'keys': [CCS + r'\Control\LsaExtensionConfig\LsaSrv'], 'mode': 'value', 'names': ['Extensions'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547.008', 'check': 'PERS-ASEP', 'each': ',', 'hideStock': True, 'bare': 'system',
     'why': 'An LSA extension that is not a Windows component is registered; the Local Security Authority loads it at boot',
     'note': 'The list is part of Windows. Take the added name out of it in Registry Editor once you know what set it.',
     'ref': ''},
    {'id': 'ntdsext', 'label': 'Directory service extension', 'keys': [CCS + r'\Services\NTDS'], 'mode': 'value', 'names': ['LsaDbExtPt', 'DirectoryServiceExtPt'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547.008', 'check': 'PERS-ASEP', 'bare': 'system',
     'why': 'An extension DLL that is not a Windows component is set for the directory service inside the Local Security Authority',
     'note': NOTE_ABSENT, 'ref': ''},
    # ---- Explorer
    {'id': 'shelldelayload', 'label': 'Shell object loaded at sign-in', 'mode': 'values', 'names': [],
     'keys': ['HKLM\\' + CV + '\\ShellServiceObjectDelayLoad', 'HKCU\\' + CV + '\\ShellServiceObjectDelayLoad', 'HKLM\\' + WOWCV + '\\ShellServiceObjectDelayLoad'],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A class that is not part of Windows is set to load into Explorer at every sign-in',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'shellserviceobjects', 'label': 'Shell service object', 'keys': [EXPLORER + r'\ShellServiceObjects'], 'mode': 'subkeys', 'names': [''], 'datum': 'key',
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A shell service object that is not validly signed is registered; Explorer loads it at every sign-in',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'shellexecutehooks', 'label': 'Shell execute hook', 'keys': [EXPLORER + r'\ShellExecuteHooks', 'HKLM\\' + WOWCV + '\\Explorer\\ShellExecuteHooks'], 'mode': 'values', 'names': [], 'datum': 'name',
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A hook that is not part of Windows is registered for the programs and documents started through Explorer',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'sharedtaskscheduler', 'label': 'Shared task scheduler object', 'keys': [EXPLORER + r'\SharedTaskScheduler', 'HKLM\\' + WOWCV + '\\Explorer\\SharedTaskScheduler'], 'mode': 'values', 'names': [], 'datum': 'name',
     'kind': 'clsid', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A class that is not part of Windows is set to load into Explorer through the shared task scheduler list, which a default Windows leaves empty; no program of Windows 11 26H2 reads it any more',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'bho', 'label': 'Browser helper object', 'keys': [EXPLORER + r'\Browser Helper Objects', 'HKLM\\' + WOWCV + '\\Explorer\\Browser Helper Objects'], 'mode': 'subkeys', 'names': [''], 'datum': 'key',
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1176', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A browser helper object that is not validly signed is registered; Internet Explorer mode loads it into every page',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'iconoverlay', 'label': 'Icon overlay handler', 'keys': [EXPLORER + r'\ShellIconOverlayIdentifiers'], 'mode': 'subkeys', 'names': [''], 'datum': 'keyor',
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Low', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'An icon overlay handler that is not validly signed is registered; Explorer loads it at every sign-in',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'shellhandlers', 'label': 'Shell extension', 'mode': 'subkeys', 'names': [''], 'datum': 'keyor',
     'keys': [root + cls + '\\shellex\\' + k for root in ('HKLM\\SOFTWARE\\Classes\\', 'HKCU\\Software\\Classes\\') for cls, kinds in HANDLER_SETS for k in kinds],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Low', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A shell extension that is not validly signed is registered; Explorer loads it when a menu or property sheet of a file, folder or drive opens',
     'note': NOTE_PRODUCT, 'ref': 'https://learn.microsoft.com/en-us/windows/win32/shell/reg-shell-exts'},
    {'id': 'mycomputer', 'label': 'Drive tool command', 'mode': 'value', 'names': [''],
     'keys': [EXPLORER + '\\MyComputer\\' + k for k in ('BackupPath', 'cleanuppath', 'DefragPath')],
     'kind': 'cmd', 'trust': 'windows', 'sev': 'Medium', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A tool button on the properties of a drive (clean up, defragment, back up) starts a program that is not a Windows component',
     'note': 'The defaults are cleanmgr.exe, dfrgui.exe and sdclt.exe in the system folder. Write the right one back in Registry Editor.',
     'ref': ''},
    {'id': 'protocolhandler', 'label': 'URL protocol handler or filter', 'mode': 'subkeys', 'names': ['CLSID'],
     'keys': [r'HKLM\SOFTWARE\Classes\PROTOCOLS\Handler', r'HKLM\SOFTWARE\Classes\PROTOCOLS\Filter', r'HKCU\Software\Classes\PROTOCOLS\Handler', r'HKCU\Software\Classes\PROTOCOLS\Filter'],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546.015', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A handler that is not validly signed is registered for a URL scheme or content type; programs that open such links through Windows load it',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'langbaraddin', 'label': 'Language bar add-in', 'mode': 'subkeys', 'names': ['FilePath'],
     'keys': [r'HKLM\SOFTWARE\Microsoft\CTF\LangBarAddin', r'HKCU\Software\Microsoft\CTF\LangBarAddin'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'A language bar add-in that is not validly signed is registered; the text input service loads it into the programs of a session; no program of Windows 11 26H2 reads it any more',
     'note': NOTE_PRODUCT, 'ref': ''},
    # ---- Services
    {'id': 'servicefailure', 'label': 'Service failure command', 'keys': [CCS + r'\Services'], 'mode': 'subkeys', 'names': ['FailureCommand'],
     'kind': 'cmd', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1574.011', 'check': 'PERS-ASEP', 'hideStock': True,
     # Read on Windows 10 22H2 (build 19045): two services ship with a failure command that names no program.
     'stock': [{'key': CCS + r'\Services\MSiSCSI', 'data': 'customScript.cmd'}, {'key': CCS + r'\Services\WEPHOSTSVC', 'data': 'not used'}],
     'why': 'A program that is not a Windows component is set to run whenever this service fails',
     'note': 'The command is part of the recovery settings of the service. Clear it on the Recovery tab of the service, or with sc.exe failure.',
     'ref': 'https://attack.mitre.org/techniques/T1574/011/'},
    {'id': 'perflibrary', 'label': 'Performance counter DLL', 'keys': [CCS + r'\Services'], 'mode': 'subkeys', 'names': ['Library'], 'deep': 'Performance',
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1574.011', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A performance counter DLL that is not validly signed is registered; Windows loads it wherever counters are read',
     'note': NOTE_PRODUCT, 'ref': 'https://attack.mitre.org/techniques/T1574/011/'},
    # Windows 10 stores a command line here (CompatTelRunner.exe -m:appraiser.dll -f:...). Windows 11 24H2 stores
    # the DLL in Binary (a bare name, loaded from the system folder) and the function it runs in Command, which then
    # names no program: the DLL is judged instead.
    {'id': 'telemetrycmd', 'label': 'Compatibility telemetry command', 'keys': ['HKLM\\' + NTCV + '\\AppCompatFlags\\TelemetryController'], 'mode': 'subkeys', 'names': ['Command'],
     'dllValue': 'Binary',
     'kind': 'cmd', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1053.005', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'The compatibility telemetry task is set to run a program that is not a Windows component',
     'note': NOTE_ABSENT, 'ref': ''},
    # ---- Winsock
    {'id': 'winsocknsp', 'label': 'Winsock namespace provider', 'mode': 'subkeys', 'names': ['LibraryPath'],
     'keys': [CCS + '\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\' + k for k in ('Catalog_Entries', 'Catalog_Entries64')],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A name resolution provider that is not part of Windows is registered; every program that resolves names loads it',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'winsocklsp', 'label': 'Winsock protocol provider', 'mode': 'subkeys', 'names': ['PackedCatalogItem'], 'packed': True,
     'keys': [CCS + '\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\' + k for k in ('Catalog_Entries', 'Catalog_Entries64')],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A network protocol provider that is not part of Windows is registered; every program that opens a socket loads it',
     'note': 'A layered provider is removed by uninstalling its product. By hand, "netsh winsock reset" puts the Windows catalog back; the PC must restart after it.',
     'ref': ''},
    {'id': 'autodial', 'label': 'Winsock autodial DLL', 'keys': [CCS + r'\Services\WinSock2\Parameters'], 'mode': 'value', 'names': ['AutodialDLL'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1574.011', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'The autodial helper that Winsock loads into programs was changed to a DLL that is not a Windows component',
     'note': 'The default is %SystemRoot%\\System32\\rasadhlp.dll. Write it back in Registry Editor once you know what changed it.',
     'ref': 'https://attack.mitre.org/techniques/T1574/011/'},
    # ---- Print and fax
    {'id': 'printprovider', 'label': 'Print provider', 'keys': [CCS + r'\Control\Print\Providers'], 'mode': 'subkeys', 'names': ['Name'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevSigned': 'Low', 'act': 'none', 'attack': 'T1547.012', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A print provider that is not part of Windows is registered; the print spooler loads it at start',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'faxprovider', 'label': 'Fax device provider', 'keys': [r'HKLM\SOFTWARE\Microsoft\Fax\Device Providers'], 'mode': 'subkeys', 'names': ['ImageName'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True,
     'why': 'A fax device provider that is not a Windows component is registered; the fax service loads it; no program of Windows 11 26H2 reads it any more',
     'note': NOTE_PRODUCT, 'ref': ''},
    # ---- Codecs and other system DLL lists
    {'id': 'drivers32', 'label': 'Codec or media driver', 'mode': 'values', 'names': [],
     'keys': ['HKLM\\' + NTCV + '\\Drivers32', 'HKLM\\' + WOWNTCV + '\\Drivers32', 'HKCU\\' + NTCV + '\\Drivers32'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Low', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A codec or media driver that is not validly signed is registered; programs that play or record media load it',
     'note': NOTE_PRODUCT, 'ref': ''},
    {'id': 'fontdrivers', 'label': 'Font driver', 'keys': ['HKLM\\' + NTCV + '\\Font Drivers'], 'mode': 'values', 'names': [],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A font driver that is not a Windows component is registered; no program of Windows 11 26H2 reads it any more',
     'note': NOTE_ABSENT, 'ref': ''},
    {'id': 'iconservicelib', 'label': 'Icon service library', 'keys': ['HKLM\\' + NTCV + '\\Windows'], 'mode': 'value', 'names': ['IconServiceLib'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'The icon library that Windows loads at sign-in was changed to a DLL that is not a Windows component',
     'note': 'The default is IconCodecService.dll. Write it back in Registry Editor once you know what changed it.',
     'ref': ''},
    {'id': 'nlsoverride', 'label': 'Word breaker override', 'keys': [CCS + r'\Control\ContentIndex\Language'], 'mode': 'subkeys', 'names': ['StemmerDLLPathOverride', 'WBDLLPathOverride'],
     'kind': 'dll', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A word breaker or stemmer DLL that is not a Windows component is set for a language; the search indexer loads it',
     'note': NOTE_ABSENT, 'ref': ''},
    # ---- Signature checking itself
    {'id': 'sipdll', 'label': 'Signature format handler', 'mode': 'subkeys', 'names': ['Dll'],
     'keys': [root + '\\OID\\EncodingType 0\\' + f for root in CRYPT_ROOTS for f in SIP_FUNCS],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevWritable': 'Critical', 'act': 'none', 'attack': 'T1553.003', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A DLL that is not validly signed is registered to read or verify the signatures of a file format; with it in place a signature check, including the ones Palisade makes, can be made to say whatever the DLL returns',
     'note': NOTE_PRODUCT, 'ref': 'https://attack.mitre.org/techniques/T1553/003/'},
    {'id': 'trustprovider', 'label': 'Trust provider', 'mode': 'subkeys', 'names': ['$DLL'],
     'keys': [root + '\\Providers\\Trust\\' + f for root in CRYPT_ROOTS for f in TRUST_STEPS],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'sevWritable': 'Critical', 'act': 'none', 'attack': 'T1553.003', 'check': 'PERS-ASEP', 'hideStock': True, 'bare': 'system',
     'why': 'A DLL that is not validly signed is registered as a step of signature verification, so it decides what counts as trusted',
     'note': NOTE_PRODUCT, 'ref': 'https://attack.mitre.org/techniques/T1553/003/'},
    # ---- Office and Remote Desktop client
    {'id': 'outlookhome', 'label': 'Outlook folder home page', 'mode': 'subkeys', 'names': ['URL'],
     'keys': [fmt % v for v in OFFICE_VERSIONS for fmt in (r'HKCU\Software\Microsoft\Office\%s\Outlook\WebView', r'HKCU\Software\Policies\Microsoft\Office\%s\Outlook\WebView')],
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1137.004', 'check': 'PERS-ASEP',
     'why': 'A home page is set for an Outlook folder; Outlook loads that page, and the script in it, when the folder opens, and current Outlook sets none',
     'ref': 'https://attack.mitre.org/techniques/T1137/004/'},
    {'id': 'officeaddins', 'label': 'Office add-in', 'mode': 'subkeys', 'names': [''], 'datum': 'key',
     'keys': [root + app + '\\Addins' for root in ('HKCU\\Software\\Microsoft\\Office\\', 'HKLM\\SOFTWARE\\Microsoft\\Office\\', 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Office\\') for app in OFFICE_ADDIN_APPS],
     'kind': 'clsid', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1137.006', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'An Office add-in that is not validly signed is registered; the Office program loads it at every start',
     'note': 'Add-ins are turned off and removed in the Office program under File, Options, Add-ins, or by uninstalling the product that registered them.',
     'ref': 'https://attack.mitre.org/techniques/T1137/006/'},
    {'id': 'mstscaddin', 'label': 'Remote Desktop client add-in', 'mode': 'subkeys', 'names': ['Name'],
     'keys': [r'HKCU\Software\Microsoft\Terminal Server Client\Default\AddIns', r'HKLM\SOFTWARE\Microsoft\Terminal Server Client\Default\AddIns'],
     'kind': 'dll', 'trust': 'signed', 'sev': 'Medium', 'sevWritable': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP', 'hideStock': True, 'signedAnywhere': True,
     'why': 'An add-in that is not validly signed is registered for the Remote Desktop client, which loads it in every connection',
     'note': NOTE_PRODUCT, 'ref': ''},
    # ---- 1.21.0: Windows 11 group 1 (docs/REVIEW.md, 1.21.0, has the source of each row)
    {'id': 'appxdebugger', 'label': 'Packaged app debugger', 'keys': [r'HKCU\Software\Microsoft\Windows\CurrentVersion\PackagedAppXDebug'],
     'mode': 'subkeys', 'names': [''],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A debugger is set for a packaged app of this user; Windows starts that program every time the app starts, and sets none by itself',
     'ref': 'https://docs.dissect.tools/en/stable/plugins/appxdebugkeys.html'},
    {'id': 'appxdebugpath', 'label': 'Packaged app debugger (activation)', 'keys': [r'HKCU\Software\Classes\ActivatableClasses\Package'],
     'mode': 'subsubkeys', 'mid': 'DebugInformation', 'names': ['DebugPath'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'remove', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'A debugger is set for an application of a packaged app; Windows starts that program when the application is activated, and sets none by itself',
     'ref': 'https://docs.dissect.tools/en/stable/plugins/appxdebugkeys.html'},
    # A stock Windows 11 24H2 has about a hundred of these classes: most hold only DelegateExecute, some a quoted
    # program inside WindowsApps. A command anywhere else is what the Narrator Feedback Hub and WSReset hijacks write.
    {'id': 'appxshell', 'label': 'Packaged app open command', 'keys': [r'HKCU\Software\Classes'],
     'mode': 'subkeys', 'onlySubRe': r'(?i)^AppX[0-9a-z]{32}$', 'deep': 'Shell\\open\\command', 'deepOnly': True, 'names': [''],
     'normalRe': r'(?i)^"[a-z]:\\(?:program files\\windowsapps|windows\\systemapps)\\(?![^"]*\\\.\.\\)[^"]+\.exe"(?:\s[^"]*(?:"[^"]*"[^"]*)*)?$',
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1546', 'check': 'PERS-ASEP',
     'why': 'The open command of a packaged app class of this user runs a program outside the folders of packaged apps; Windows runs it in place of the app (the Feedback Hub and WSReset hijacks)',
     'note': 'Delete the (default) value of the command key in Registry Editor; when the key has no DelegateExecute value left, reinstalling or repairing the app puts it back.',
     'ref': 'https://detection.fyi/sigmahq/sigma/windows/registry/registry_event/registry_event_narrator_feedback_persistance/'},
    {'id': 'wslinstall', 'label': 'WSL install location', 'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\MSI'],
     'mode': 'value', 'names': ['InstallLocation'],
     'normalRe': r'(?i)^[a-z]:\\program files\\(?:wsl|windowsapps\\microsoftcorporationii\.windowssubsystemforlinux_[^\\]+)\\?$',
     'normalRawRe': r'(?i)^%ProgramFiles%\\(?:wsl|windowsapps\\microsoftcorporationii\.windowssubsystemforlinux_[^\\]+)\\?$',
     'kind': 'path', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1202', 'check': 'PERS-ASEP',
     'why': 'WSL is registered as installed somewhere other than its own folder; the wsl.exe in System32 runs the wsl.exe it finds there',
     'note': 'Repair or reinstall WSL (wsl --update, or the Windows Subsystem for Linux app), which writes its own folder back.',
     'ref': 'https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_wsl_installlocation_registry_key_modification/'},
    # WSL plugins (1.27.0): the WSL service, which runs as LocalSystem, loads each DLL named here when WSL starts.
    # WSL refuses a plugin that is not signed; Microsoft Defender for Endpoint registers a signed one.
    {'id': 'wslplugin', 'label': 'WSL plugin', 'keys': [r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\Plugins'],
     'mode': 'values', 'names': [],
     'kind': 'dll', 'trust': 'signed', 'sev': 'High', 'act': 'none', 'attack': 'T1547', 'check': 'PERS-ASEP',
     'why': 'A DLL is registered as a WSL plugin; the WSL service loads it as LocalSystem whenever WSL starts',
     'note': 'If the plugin is not one you installed, delete its value under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Lxss\\Plugins and the DLL.',
     'ref': 'https://learn.microsoft.com/en-us/windows/wsl/wsl-plugins'},
    # On Windows 11 24H2 most registrations are settings whose StartExe is a number, not a program.
    {'id': 'assistivetech', 'label': 'Assistive technology', 'keys': ['HKLM\\' + NTCV + r'\Accessibility\ATs'],
     'mode': 'subkeys', 'names': ['StartExe'], 'normalRe': r'^\d+$',
     'kind': 'cmd', 'trust': 'windows', 'sev': 'High', 'act': 'none', 'attack': 'T1546.008', 'check': 'PERS-ASEP', 'hideStock': True,
     # 1.23.1: Screen Tint, which Windows 11 26H2 registers with a bare name and no file. AtBroker.exe lists it
     # with colorfiltering, livecaptions and voiceaccess as one it starts itself (docs/REVIEW.md, 1.23.1).
     'stock': [{'key': 'HKLM\\' + NTCV + r'\Accessibility\ATs\ScreenTint', 'data': 'screentint'}],
     'why': 'An assistive technology that is not a Windows component is registered; Windows starts it at sign-in and on the sign-in screen when a user turns it on',
     'note': 'An assistive technology is removed by uninstalling its product. By hand, delete its subkey in Registry Editor at the location shown.',
     'ref': 'https://learn.microsoft.com/en-us/windows/win32/winauto/ease-of-access---assistive-technology-registration'},
    {'id': 'provcommand', 'label': 'Provisioning command', 'keys': [r'HKLM\SOFTWARE\Microsoft\Provisioning\Commands'],
     'mode': 'tree', 'depth': 3, 'names': ['CommandLine'],
     'kind': 'cmd', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1202', 'check': 'PERS-ASEP',
     'why': 'A command is registered for provlaunch.exe, a signed Windows program that runs it on request; a provisioning package deletes its commands once they have run',
     'note': NOTE_ABSENT,
     'ref': 'https://lolbas-project.github.io/lolbas/Binaries/Provlaunch/'},
    {'id': 'webview2folder', 'label': 'WebView2 browser folder', 'keys': ENV_KEYS, 'mode': 'value', 'names': ['WEBVIEW2_BROWSER_EXECUTABLE_FOLDER'],
     'kind': 'path', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1574', 'check': 'PERS-ASEP',
     'why': 'Every program of this scope that shows web content through WebView2 is told to load the browser from this folder instead of the installed WebView2 runtime',
     'note': 'Expected only with a fixed-version WebView2 runtime that your organization deploys. Delete the variable under System, Advanced system settings, Environment Variables.',
     'ref': 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies'},
    {'id': 'webview2args', 'label': 'WebView2 browser arguments', 'keys': ENV_KEYS, 'mode': 'value', 'names': ['WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS'],
     'kind': 'text', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1185', 'check': 'PERS-ASEP',
     'why': 'Extra browser switches are given to every WebView2 browser of this scope; switches such as a remote debugging port or an extension to load let another program read and drive what the app shows',
     'note': 'Delete the variable under System, Advanced system settings, Environment Variables once you know what set it.',
     'ref': 'https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/webview-features-flags'},
    {'id': 'webview2policy', 'label': 'WebView2 browser folder policy', 'mode': 'values', 'names': [],
     'keys': [r'HKLM\SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder', r'HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder'],
     'kind': 'path', 'trust': 'none', 'sev': 'Medium', 'act': 'none', 'attack': 'T1574', 'check': 'PERS-ASEP',
     'why': 'A policy makes the apps it names load the WebView2 browser from this folder instead of the installed runtime',
     'note': 'Expected only with a fixed-version WebView2 runtime that your organization deploys; the policy is changed where it is set (Group Policy or Intune).',
     'ref': 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies'},
    # Sysmon registers its minifilter at altitude 385201; another altitude stops it loading at boot (Shhmon). The
    # driver can be renamed, so every service is looked at for the instance Sysmon creates.
    {'id': 'sysmonaltitude', 'label': 'Sysmon driver altitude', 'keys': [CCS + r'\Services'],
     'mode': 'subkeys', 'deep': 'Instances\\Sysmon Instance', 'deepOnly': True, 'names': ['Altitude'], 'normalRe': r'^385201$',
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1685', 'check': 'PERS-ASEP',
     'why': 'The Sysmon driver is registered at an altitude other than its own (385201), so it fails to load when Windows starts and Sysmon records nothing',
     'note': 'Install Sysmon again (sysmon -u, then sysmon -i with your configuration), which writes its altitude back.',
     'ref': 'https://github.com/trustedsec/SysmonCommunityGuide/blob/master/chapters/the-sysmon-driver.md'},
    {'id': 'hvcidisallowed', 'label': 'Drivers blocked by memory integrity', 'keys': [CCS + r'\Control\CI'],
     'mode': 'tree', 'depth': 2, 'names': ['HVCIDisallowedImages'], 'each': ',;',
     'kind': 'text', 'trust': 'none', 'sev': 'High', 'act': 'none', 'attack': 'T1685', 'check': 'PERS-ASEP',
     'why': 'Memory integrity is told to block a driver by its file name, a setting Microsoft does not document and Windows does not set; it is used to stop the drivers of security products from loading',
     'note': NOTE_ABSENT,
     'ref': 'https://github.com/yardenshafir/conference_talks'},
]

# Places that code of their own in src/60_inventory.ps1 reads and judges. They are listed here only so that a
# reference snapshot records their raw content too (Get-PlStartupEntries): same fields, no rule.
ASEP_EXTRA = [
    {'id': 'x-run', 'label': 'Run key', 'mode': 'values', 'names': [],
     'keys': [h + '\\' + c + '\\' + k for h, c in (('HKLM', CV), ('HKLM', WOWCV), ('HKCU', CV)) for k in ('Run', 'RunOnce')] +
             ['HKLM\\' + CV + '\\Policies\\Explorer\\Run', 'HKCU\\' + CV + '\\Policies\\Explorer\\Run']},
    {'id': 'x-winlogon', 'label': 'Winlogon', 'mode': 'value', 'names': ['Shell', 'Userinit'], 'keys': ['HKLM\\' + NTCV + '\\Winlogon']},
    {'id': 'x-winlogon-user', 'label': 'Winlogon (user)', 'mode': 'value', 'names': ['Shell'], 'keys': ['HKCU\\' + NTCV + '\\Winlogon']},
    {'id': 'x-ifeo', 'label': 'Image file execution option', 'mode': 'subkeys', 'names': ['Debugger'], 'keys': IFEO_KEYS},
    {'id': 'x-exit', 'label': 'Process exit monitor', 'mode': 'subkeys', 'names': ['MonitorProcess', 'ReportingMode'],
     'keys': ['HKLM\\' + NTCV + '\\SilentProcessExit', 'HKLM\\' + WOWNTCV + '\\SilentProcessExit']},
    {'id': 'x-appinit', 'label': 'AppInit', 'mode': 'value', 'names': ['AppInit_DLLs', 'LoadAppInit_DLLs', 'RequireSignedAppInit_DLLs'],
     'keys': ['HKLM\\' + NTCV + '\\Windows', 'HKLM\\' + WOWNTCV + '\\Windows']},
    {'id': 'x-appcert', 'label': 'AppCertDlls', 'mode': 'values', 'names': [], 'keys': [SESSMGR + r'\AppCertDlls']},
    {'id': 'x-lsa', 'label': 'LSA packages', 'mode': 'value', 'names': ['Authentication Packages', 'Notification Packages', 'Security Packages'], 'keys': [CCS + r'\Control\Lsa']},
    {'id': 'x-lsa-os', 'label': 'LSA packages (OSConfig)', 'mode': 'value', 'names': ['Security Packages'], 'keys': [CCS + r'\Control\Lsa\OSConfig']},
    {'id': 'x-netsh', 'label': 'Netsh helper', 'mode': 'values', 'names': [], 'keys': [r'HKLM\SOFTWARE\Microsoft\NetSh', r'HKLM\SOFTWARE\WOW6432Node\Microsoft\NetSh']},
    {'id': 'x-print', 'label': 'Print monitor or processor', 'mode': 'subkeys', 'names': ['Driver'],
     'keys': [CCS + r'\Control\Print\Monitors', CCS + r'\Control\Print\Environments\Windows x64\Print Processors',
              CCS + r'\Control\Print\Environments\Windows ARM64\Print Processors']},
    {'id': 'x-time', 'label': 'Time provider', 'mode': 'subkeys', 'names': ['DllName'], 'keys': [CCS + r'\Services\W32Time\TimeProviders']},
    {'id': 'x-bootexec', 'label': 'Boot execute', 'mode': 'value', 'names': ['BootExecute', 'BootExecuteNoPnpSync', 'SetupExecute', 'SetupExecuteNoPnpSync', 'PlatformExecute', 'Execute', 'S0InitialCommand'], 'keys': [SESSMGR]},
    {'id': 'x-netprovider', 'label': 'Network provider order (hardware)', 'mode': 'value', 'names': ['ProviderOrder'],
     'keys': [CCS + r'\Control\NetworkProvider\HwOrder']},
    {'id': 'x-usercom', 'label': 'Per-user COM class', 'mode': 'subsubkeys', 'names': [''], 'keys': [r'HKCU\Software\Classes\CLSID']},
    {'id': 'x-safebootshell', 'label': 'Safe Mode command prompt', 'mode': 'value', 'names': ['AlternateShell'], 'keys': [CCS + r'\Control\SafeBoot']},
]
ASEP_MODES = ('value', 'values', 'subkeys', 'subvalues', 'subsubkeys', 'tree', 'special')
ASEP_DATUM = ('data', 'name', 'key', 'keyor')
ASEP_KINDS = ('cmd', 'dll', 'path', 'clsid', 'text')
ASEP_TRUST = ('none', 'windows', 'signed')
ASEP_ACTS = ('remove', 'reset', 'none')
ASEP_CHECKS = ('PERS-ASEP', 'PERS-WINLOGON')     # the literals New-PlWatchedItem can tag (tools/pslint.py rule 19 reads them)

# Software that no longer gets security updates. docs/RESEARCH-1.5.md has the source of every date.
#   kind     program: matched against the name of an installed program (the Uninstall keys)
#            appx: matched against the name of a Store package
#   re       pattern for the name; with "ends" its capture groups, joined by a dot, pick the date
#   end      the day updates stopped (YYYY-MM-DD); "approx": the source gives the month, the day is its last
#   product  how the finding names it
EOL = [
    {'id': 'dotnet', 'kind': 'program', 'product': '.NET',
     're': r'(?i)^Microsoft (?:\.NET (?!Framework)(?:Core )?(?:Runtime|SDK|Host(?: FX Resolver)?|AppHost Pack|Targeting Pack)?|Windows Desktop Runtime|ASP\.NET Core)[^0-9]{0,40}(\d+)\.(\d+)\.\d',
     'ends': {'1.0': '2019-06-27', '1.1': '2019-06-27', '2.0': '2018-10-01', '2.1': '2021-08-21', '2.2': '2019-12-23', '3.0': '2020-03-03', '3.1': '2022-12-13',
              '5.0': '2022-05-10', '6.0': '2024-11-12', '7.0': '2024-05-14', '8.0': '2026-11-10', '9.0': '2026-11-10', '10.0': '2028-11-14', '11.0': '2028-11-14'},
     'ref': 'https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core'},
    {'id': 'office', 'kind': 'program', 'product': 'Microsoft Office',
     're': r'(?i)^Microsoft (?:Office|Visio|Project)\b.{0,60}\b(2010|2013|2016|2019|2021)\b',
     'ends': {'2010': '2020-10-13', '2013': '2023-04-11', '2016': '2025-10-14', '2019': '2025-10-14', '2021': '2026-10-13'},
     'ref': 'https://support.microsoft.com/KB/5002369'},
    {'id': 'flash', 'kind': 'program', 'product': 'Adobe Flash Player', 're': r'(?i)^Adobe Flash Player\b', 'end': '2020-12-31',
     'ref': 'https://www.adobe.com/uk/products/flashplayer/enterprise-end-of-life.html'},
    {'id': 'shockwave', 'kind': 'program', 'product': 'Adobe Shockwave Player', 're': r'(?i)^Adobe Shockwave Player\b', 'end': '2019-04-09', 'ref': ''},
    {'id': 'silverlight', 'kind': 'program', 'product': 'Microsoft Silverlight', 're': r'(?i)^Microsoft Silverlight\b', 'end': '2021-10-12',
     'ref': 'https://support.microsoft.com/en-us/kb/4513807'},
    {'id': 'quicktime', 'kind': 'program', 'product': 'QuickTime for Windows', 're': r'(?i)^QuickTime(?: \d+)?$', 'end': '2016-04-14',
     'ref': 'https://us-cert.cisa.gov/ncas/alerts/TA16-105A'},
    {'id': 'python2', 'kind': 'program', 'product': 'Python 2', 're': r'(?i)^Python 2\.\d', 'end': '2020-01-01', 'ref': 'https://www.python.org/doc/sunset-python-2/'},
    {'id': 'paint3d', 'kind': 'appx', 'product': 'Paint 3D', 're': r'(?i)^Microsoft\.MSPaint$', 'end': '2024-11-04',
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    {'id': 'cortana', 'kind': 'appx', 'product': 'Cortana', 're': r'(?i)^Microsoft\.549981C3F5F10$', 'end': '2023-06-30', 'approx': True,
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    # 1.35.0 (R-534): 2023-12-31 was the day of the announcement. Microsoft went on with updates through November 2026 on
    # Windows 11 23H2 (Deprecated features, Microsoft Learn), and the finding was ranked as if they had ended long before.
    {'id': 'mixedreality', 'kind': 'appx', 'product': 'Mixed Reality Portal', 're': r'(?i)^Microsoft\.MixedReality\.Portal$', 'end': '2026-11-30', 'approx': True,
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    {'id': 'maps', 'kind': 'appx', 'product': 'Maps', 're': r'(?i)^Microsoft\.WindowsMaps$', 'end': '2025-07-31', 'approx': True,
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    {'id': '3dviewer', 'kind': 'appx', 'product': '3D Viewer', 're': r'(?i)^Microsoft\.Microsoft3DViewer$', 'end': '2026-07-01',
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    {'id': '3dbuilder', 'kind': 'appx', 'product': '3D Builder', 're': r'(?i)^Microsoft\.3DBuilder$', 'end': '2024-07-31', 'approx': True,
     'ref': 'https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features'},
    {'id': 'skype', 'kind': 'appx', 'product': 'Skype', 're': r'(?i)^Microsoft\.SkypeApp$', 'end': '2025-05-05', 'ref': ''},
    {'id': 'mail', 'kind': 'appx', 'product': 'Mail and Calendar', 're': r'(?i)^microsoft\.windowscommunicationsapps$', 'end': '2024-12-31',
     'ref': 'https://support.microsoft.com/en-us/outlook/outlook-for-windows-the-future-of-mail-calendar-and-people-on-windows-11'},
]
# A product whose updates ended more than this many days ago is reported at Medium, a newer end at Low.
EOL_OLD_DAYS = 365

HOSTS_VENDOR_RE = r'(?i)(?:microsoft|windowsupdate|windows\.com|msftncsi|msftconnecttest|defender|smartscreen|crowdstrike|sentinelone|sophos|eset|kaspersky|mcafee|symantec|norton|avast|\bavg\b|malwarebytes|bitdefender|trendmicro|webroot|cylance|carbonblack|virustotal|huntress|blackberry)'
ROOTCA_BAD_RE = r'(?i)(?:superfish|edellroot|komodia|privdog|do_not_trust|fiddler|mitmproxy|portswigger|burp|charles proxy|sennheiser)'
ROOTCA_INSPECT_RE = r'(?i)(?:zscaler|netskope|palo alto|fortinet|fortigate|cisco umbrella|blue coat|forcepoint|websense|iboss|menlo security|lightspeed|securly|goguardian|sophos ssl|cato networks)'

# 1.33.0: roots every Windows trusts, by SHA-1 thumbprint. Windows keeps Microsoft's list of trusted roots in the
# registry (EncodedCtl, https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-trust), and that list
# is what a root is compared with; these are for a PC that has no copy of it yet. Which roots Windows needs is
# https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/trusted-root-certificates-are-required
# and every thumbprint was read in the list Microsoft signs and publishes
# (http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab, 2026-12-23); those of 2010 and
# later are on https://www.microsoft.com/pkiops/docs/repository.htm as well. [VERIFIED]
ROOTCA_WINDOWS = {
    'CDD4EEAE6000AC7F40C3802C171E30148030C072': 'Microsoft Root Certificate Authority',
    'A43489159A520F0D93D032CCAF37E7FE20A8B419': 'Microsoft Root Authority',
    '3B1EFD3A66EA28B16697394703A72CA340A05BD5': 'Microsoft Root Certificate Authority 2010',
    '8F43288AD272F3103B6FB1428485EA3014C0BCFE': 'Microsoft Root Certificate Authority 2011',
    '0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8': 'Microsoft Time Stamp Root Certificate Authority 2014',
    '06F1AA330B927B753A40E68CDF22E34BCBEF3352': 'Microsoft ECC Product Root Certificate Authority 2018',
    '31F9FC8BA3805986B721EA7295C65B3A44534274': 'Microsoft ECC TS Root Certificate Authority 2018',
    'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2': 'Microsoft Identity Verification Root Certificate Authority 2020',
    '92B46C76E13054E104F230517E6E504D43AB10B5': 'Symantec Enterprise Mobile Root for Microsoft',
    'BE36A4562FB2EE05DBB3D32323ADF445084ED656': 'Thawte Timestamping CA',
    '18F7C1FCC3090203FD5BAA2F861A754976C8DD25': 'NO LIABILITY ACCEPTED, (c)97 VeriSign, Inc.',
}
# Two roots of the 1990s that Windows still needs and Microsoft's list does not hold. Microsoft gives their names, serial
# numbers and last days on the page of required roots, not their thumbprints; all three have to match.
ROOTCA_OLD = [
    {'text': 'Microsoft Authenticode(tm) Root Authority', 'serial': '01', 'year': 1999},
    {'text': 'Copyright (c) 1997 Microsoft Corp.', 'serial': '01', 'year': 1999},
]

# 1.24.0: voiceaccess.exe and eoaexperiences.exe (the text cursor indicator) of Windows 11. Their assistive technology
# entries hold CopySettingsToLockedDesktop = 1, as those of Magnifier, Narrator and the on-screen keyboard do, and
# Live Captions' does not (read on Windows 11 26H2, docs/REVIEW.md 1.24.0). A missing file is skipped (Windows 10).
ACCESSIBILITY = ['sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe',
                 'voiceaccess.exe', 'eoaexperiences.exe']

# 1.35.0 (R-531): two places of the order in which Windows Setup looks for an answer file were missing (Windows Setup
# Automation Overview, Microsoft Learn): Autounattend.xml in Panther\Unattend, and the file, of any name, that the value
# UnattendFile under HKLM\SYSTEM\Setup points to. That one is read from the registry in Get-PlInvPersistence.
UNATTEND_PATHS = [r'%SystemRoot%\Panther\Unattend.xml', r'%SystemRoot%\Panther\Unattended.xml', r'%SystemRoot%\Panther\Unattend\Unattend.xml',
                  r'%SystemRoot%\Panther\Unattend\Autounattend.xml',
                  r'%SystemRoot%\Panther\Unattend\Unattended.xml', r'%SystemRoot%\System32\Sysprep\unattend.xml',
                  r'%SystemRoot%\System32\Sysprep\sysprep.xml', r'%SystemRoot%\System32\Sysprep\Panther\unattend.xml',
                  r'%SystemDrive%\unattend.xml', r'%SystemDrive%\autounattend.xml']

PRIV_EXPECTED = {
    'SeDebugPrivilege': ['S-1-5-32-544'],
    'SeTcbPrivilege': [],
    'SeCreateTokenPrivilege': [],
    'SeLoadDriverPrivilege': ['S-1-5-32-544'],
    'SeBackupPrivilege': ['S-1-5-32-544', 'S-1-5-32-551'],
    'SeRestorePrivilege': ['S-1-5-32-544', 'S-1-5-32-551'],
    'SeTakeOwnershipPrivilege': ['S-1-5-32-544'],
    # The last one is RESTRICTED SERVICES\PrintSpoolerService: Windows' own template gives it the right (defltbase.inf,
    # SeImpersonatePrivilege, Windows 11 26H2), and CRED-URA warned about it on an untouched PC (1.35.0, R-446). The one SID
    # and not the prefix S-1-5-99-: any other restricted service with this right is still worth a look.
    'SeImpersonatePrivilege': ['S-1-5-32-544', 'S-1-5-6', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-568',
                               'S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229'],
    'SeAssignPrimaryTokenPrivilege': ['S-1-5-19', 'S-1-5-20'],
    'SeManageVolumePrivilege': ['S-1-5-32-544'],
    'SeSecurityPrivilege': ['S-1-5-32-544'],
    'SeSystemEnvironmentPrivilege': ['S-1-5-32-544'],
    'SeRelabelPrivilege': [],
    'SeEnableDelegationPrivilege': [],
}
PRIV_SERVICE_SID_PREFIXES = ['S-1-5-80-', 'S-1-5-82-', 'S-1-5-90-', 'S-1-5-83-']

# The drive shares (C$) are not among them: Windows marks its own as special, and one that is not was made by
# somebody, under a name that looks like it (1.34.0).
DEFAULT_SHARES_RE = r'(?i)^(?:admin\$|ipc\$|print\$)$'
# Shares the "Stop sharing" action refuses: the ones Windows creates itself (they come back when the Server service
# starts) and the two a domain controller cannot work without.
KEEP_SHARES_RE = r'(?i)^(?:admin\$|ipc\$|print\$|netlogon|sysvol)$'

# ---------------------------------------------------------------- processes Palisade does not end
# "End process" is offered for every listed process except the rows below. where says in which place a name counts:
#   nopath    only when Windows reports no program file for the process (kernel and minimal processes)
#   system    when the program file is directly in System32 or SysWOW64, or is not reported as a drive path
#   defender  as system, and also in the folders of Microsoft Defender (procDefenderRe)
# A program with one of these names in any other folder is a look-alike, and can be ended. The critical row is the
# list Microsoft gives for bug check 0xEF plus lsass.exe and its isolated half; the others are judgment: see
# docs/RESEARCH-1.6.md.
PROC_PROTECTED = [
    {'id': 'kernel', 'where': 'nopath',
     'names': ['system', 'system idle process', 'idle', 'registry', 'memory compression', 'memcompression', 'secure system', 'vmmem', 'vmmemwsl'],
     'why': 'It is part of the Windows kernel, not a program, and cannot be ended.'},
    {'id': 'critical', 'where': 'system',
     'names': ['smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'logonui.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe'],
     'why': 'Windows stops with a blue screen, restarts or signs everyone out when this process ends.',
     'ref': 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died'},
    {'id': 'svchost', 'where': 'system', 'names': ['svchost.exe'],
     'why': 'It is a Windows service host: several services can run inside it, and some restart the PC when they stop. Stop or disable the service instead; services are in this list too.'},
    {'id': 'console', 'where': 'system', 'names': ['conhost.exe'],
     'why': 'It draws the window of a console program and takes that program down with it. End the program itself instead.',
     'ref': 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died'},
    {'id': 'desktop', 'where': 'system', 'names': ['dwm.exe', 'fontdrvhost.exe'],
     'why': 'Windows draws the desktop with it and starts it again at once; ending it can sign you out.'},
    {'id': 'defender', 'where': 'defender',
     'names': ['msmpeng.exe', 'nissrv.exe', 'mpdefendercoreservice.exe', 'securityhealthservice.exe', 'mssense.exe', 'sensendr.exe', 'sensecncproxy.exe', 'senseir.exe'],
     'why': 'It is part of Microsoft Defender. Palisade does not stop protection software.'},
]
PROC_WHERE = ('nopath', 'system', 'defender')
PROC_DEFENDER_RE = r'(?i)^[a-z]:\\(?:programdata\\microsoft|program files)\\windows defender(?: advanced threat protection)?\\'
WELLKNOWN_LISTEN_RISK = {'3389': 'RDP', '5985': 'WinRM HTTP', '5986': 'WinRM HTTPS', '22': 'SSH', '23': 'Telnet', '21': 'FTP',
                         '5900': 'VNC', '5938': 'TeamViewer', '7070': 'AnyDesk', '1801': 'MSMQ', '4444': 'common RAT/Metasploit',
                         '8080': 'HTTP alt', '3306': 'MySQL', '1433': 'SQL Server', '5555': 'ADB/RAT'}

# Known vulnerable and malicious drivers: tools/loldrivers.json, made by tools/import_loldrivers.py from the LOLDrivers
# list (https://github.com/magicsword-io/LOLDrivers, Apache License 2.0; docs/THIRD-PARTY-NOTICES.md). Packed for the
# script as one record of 10 bytes per hash prefix: the first 8 bytes of a SHA-256 or of an Authenticode SHA-256 of a
# known sample, then the index of its driver in "names" and "cats" (2 bytes, big-endian), sorted, in base64. A prefix
# that two drivers share keeps the first. Get-PlVulnDriverIndex (src/61_hiding.ps1) unpacks it once per scan.
LOLD = json.loads((pathlib.Path(__file__).resolve().parent / 'loldrivers.json').read_text(encoding='ascii'))


def pack_vuln_drivers(doc):
    recs = {}
    for i, e in enumerate(doc['entries']):
        for pre in e['h'] + e['a']:
            recs.setdefault(pre, i)
    blob = b''.join(bytes.fromhex(pre) + i.to_bytes(2, 'big') for pre, i in sorted(recs.items()))
    return {'source': doc['source'], 'project': doc['project'], 'license': doc['license'], 'retrieved': doc['retrieved'],
            'csvSha256': doc['csvSha256'], 'names': [e['name'] for e in doc['entries']],
            'cats': ''.join(e['cat'] for e in doc['entries']), 'ids': [e['id'] for e in doc['entries']], 'count': len(recs),
            'data': base64.b64encode(blob).decode('ascii')}


VULN_DRIVERS = pack_vuln_drivers(LOLD)

# Named pipes that attack tools open under their default names (PERS-PIPES), from four Sigma rules of SigmaHQ
# (https://github.com/SigmaHQ/sigma, rules/windows/pipe_created), released under the Detection Rule License 1.1,
# which asks that the authors of a rule be named wherever its matches are shown: each item names the rule and its
# authors, and docs/THIRD-PARTY-NOTICES.md credits them. The patterns are matched without regard to case against
# the name below \\.\pipe\, from its start. Where a Sigma pattern ends in a few hexadecimal digits and nothing
# else, the end is anchored too, so a pipe with a random hexadecimal name of its own does not match by chance;
# the generic list of "CobaltStrike Named Pipe Patterns" is left out for the same reason, its regex twin is used.
PIPE_RULES = [
    {'title': 'CobaltStrike Named Pipe', 'id': 'd5601f8c-b26f-4ab0-9035-69e11a8d4ad2', 'author': 'Florian Roth (Nextron Systems), Wojciech Lesicki'},
    {'title': 'Malicious Named Pipe Created', 'id': 'fe3ac066-98bb-432a-b1e7-a5229cb39d4a', 'author': 'Florian Roth (Nextron Systems), blueteam0ps, elhoim'},
    {'title': 'CobaltStrike Named Pipe Pattern Regex', 'id': '0e7163d4-9e19-4fa7-9be6-000c61aad77a', 'author': 'Florian Roth (Nextron Systems)'},
    {'title': 'CobaltStrike Named Pipe Patterns', 'id': '85adeb13-4fc9-4e68-8a4a-c7cb2c336eb7', 'author': 'Florian Roth (Nextron Systems), Christian Burkard (Nextron Systems)'},
]
_EXACT = [('46a676ab7f179e511e30dd2dc41bd388', 'Project Sauron'), ('583da945-62af-10e8-4902-a8f205c72b2e', 'SolarWinds SUNBURST'),
          ('6e7645c4-32c5-4fe3-aabf-e94c2f4370e7', 'LiquidSnake'), ('9f81f59bc58452127884ce513865ed20', 'Project Sauron'),
          ('adschemerpc', 'Turla HyperStack'), ('ahexec', 'Sofacy group malware'), ('AnonymousPipe', 'Hidden Cobra Hoplight'), ('bc31a7', 'Pacifier'),
          ('bc367', 'Pacifier'), ('bizkaz', 'Snatch ransomware'), ('csexecsvc', 'CSExec'), ('dce_3d', 'Qbot'), ('e710f28d59aa529d6792ca6ff0ca1b34', 'Project Sauron'),
          ('gruntsvc', 'Covenant'), ('isapi_dg', 'Uroburos'), ('isapi_dg2', 'Uroburos'), ('isapi_http', 'Uroburos'), ('jaccdpqnvbrrxlaf', 'PoshC2'),
          ('lsassw', 'Wild Neutron'), ('NamePipe_MoreWindows', 'Cloud Hopper RedLeaves'), ('pcheap_reuse', 'Equation Group malware'), ('rpchlp_3', 'Project Sauron'),
          ('sdlrpc', 'Cobra Trojan'), ('svcctl', 'CrackMapExec smbexec'), ('testPipe', 'Emissary Panda HyperBro'), ('winsession', 'Wild Neutron')]
PIPES = {
    'rules': PIPE_RULES,
    'names': [{'re': r'(?i)^MSSE-.*-server', 'tool': 'Cobalt Strike', 'rule': 0},
              {'re': r'(?i)^(?:postex|status|msagent|mojo|interprocess|samr|netlogon|srvsvc|lsarpc|wkssvc)_', 'tool': 'Cobalt Strike', 'rule': 0}] +
             [{'re': '(?i)^' + re.escape(n) + '$', 'tool': t, 'rule': 1} for n, t in _EXACT] +
             [{'re': r'(?i)^Posh', 'tool': 'PoshC2', 'rule': 1}] +
             [{'re': '(?i)^' + x, 'tool': 'Cobalt Strike', 'rule': 2} for x in (
                 r'mojo\.5688\.8052\.(?:183894939787088877|35780273329370473)[0-9a-f]{2}', r'wkssvc_?[0-9a-f]{2}', r'ntsvcs_?[0-9a-f]{2}', r'DserNamePipe[0-9a-f]{2}',
                 r'SearchTextHarvester[0-9a-f]{2}', r'mypipe-(?:f|h)[0-9a-f]{2}', r'windows\.update\.manager[0-9a-f]{2,3}', r'scerpc_?[0-9a-f]{2}',
                 r'PGMessagePipe[0-9a-f]{2}', r'MsFteWds[0-9a-f]{2}', r'f4c3[0-9a-f]{2}$', r'fullduplex_[0-9a-f]{2}', r'msrpc_[0-9a-f]{4}', r'win\\msrpc_[0-9a-f]{2}',
                 r'f53f[0-9a-f]{2}$', r'rpc_[0-9a-f]{2}', r'spoolss_[0-9a-f]{2}', r'Winsock2\\CatalogChangeListener-[0-9a-f]{3}-0,')] +
             [{'re': r'(?i)^demoagent_(?:11|22)$', 'tool': 'Cobalt Strike', 'rule': 3}],
}


# Programs of security products that EDRSilencer and tools like it cut off from the network with a persistent
# Windows Filtering Platform filter (PERS-EVASION, 1.21.0). The names are the targets EDRSilencer lists
# (https://github.com/netero1010/EDRSilencer) plus the agents of CrowdStrike, Sophos and Sysmon. A persistent filter
# stores the program it matches as a lowercase device path in UTF-16 (seen on Windows 11 24H2; docs/REVIEW.md, 1.21.0).
WFP_SECURITY_PROGRAMS = sorted({
    'msmpeng.exe', 'mssense.exe', 'senseir.exe', 'sensendr.exe', 'sensecncproxy.exe', 'sensesampleuploader.exe', 'nissrv.exe',
    'mpdefendercoreservice.exe', 'securityhealthservice.exe',
    'elastic-agent.exe', 'elastic-endpoint.exe', 'filebeat.exe', 'winlogbeat.exe',
    'xagt.exe', 'qualysagent.exe',
    'sentinelagent.exe', 'sentinelagentworker.exe', 'sentinelservicehost.exe', 'sentinelstaticengine.exe', 'logprocessorservice.exe',
    'sentinelstaticenginescanner.exe', 'sentinelhelperservice.exe', 'sentinelbrowsernativehost.exe',
    'cylancesvc.exe',
    'amsvc.exe', 'crssvc.exe', 'executionpreventionsvc.exe', 'cybereasonav.exe', 'cybereasonransomfree.exe',
    'cb.exe', 'repmgr.exe', 'repux.exe', 'repwsc.exe', 'repwav.exe', 'repcli.exe',
    'taniumclient.exe', 'taniumcx.exe', 'taniumdetectengine.exe',
    'traps.exe', 'cyserver.exe', 'cytray.exe', 'cyvrfsrv.exe',
    'fortiedr.exe', 'eiconnector.exe', 'ekrn.exe', 'hurukai.exe',
    'tmlisten.exe', 'ntrtscan.exe', 'tmbmsrv.exe', 'tmccsf.exe', 'ds_agent.exe', 'coreserviceshell.exe', 'endpointbasecamp.exe',
    'csfalconservice.exe', 'csfalconcontainer.exe', 'sophoshealth.exe', 'sedservice.exe', 'sspservice.exe',
    'sysmon.exe', 'sysmon64.exe',
})

RULES = {
    'schema': 1,
    'vulnDrivers': VULN_DRIVERS, 'pipes': PIPES,
    'argRules': ARG_RULES, 'countRules': COUNT_RULES, 'pathRules': PATH_RULES, 'bidi': BIDI,
    'userWritableClasses': USER_WRITABLE_CLASSES, 'sigWeights': SIG_WEIGHTS, 'windowsPlaces': WINDOWS_PLACES, 'lolbins': LOLBINS, 'exclusionRisk': EXCLUSION_RISK, 'openers': OPENERS, 'ads': ADS,
    'rmm': [{'name': n, 'cat': c, 're': r} for n, c, r in RMM],
    'policyWeak': POLICY_WEAK, 'wmiBenign': WMI_BENIGN, 'lsaDefaults': LSA_DEFAULTS, 'invAllow': INV_ALLOW,
    'asep': ASEP, 'asepExtra': ASEP_EXTRA,
    'eol': EOL, 'eolOldDays': EOL_OLD_DAYS,
    'hostsVendorRe': HOSTS_VENDOR_RE, 'rootCaBadRe': ROOTCA_BAD_RE, 'rootCaInspectRe': ROOTCA_INSPECT_RE,
    'rootCaWindows': ROOTCA_WINDOWS, 'rootCaOld': ROOTCA_OLD,
    'accessibility': ACCESSIBILITY, 'unattendPaths': UNATTEND_PATHS,
    'privExpected': PRIV_EXPECTED, 'privServiceSidPrefixes': PRIV_SERVICE_SID_PREFIXES,
    'defaultSharesRe': DEFAULT_SHARES_RE, 'keepSharesRe': KEEP_SHARES_RE, 'listenRisk': WELLKNOWN_LISTEN_RISK,
    'procProtected': PROC_PROTECTED, 'procDefenderRe': PROC_DEFENDER_RE,
    'wfpSecurityPrograms': WFP_SECURITY_PROGRAMS,
    'severityBands': [{'min': 60, 'sev': 'High'}, {'min': 35, 'sev': 'Medium'}, {'min': 15, 'sev': 'Low'}],
}

def check_portable(pattern):
    """Reject constructs whose semantics differ between .NET and Python re.
    Scans escape sequences properly so '\\\\A' (escaped backslash + 'A') is not mistaken for '\\A'."""
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == '\\' and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt in 'AZzpPkG':
                return 'non-portable escape \\' + nxt
            i += 2
            continue
        if pattern.startswith('(?<', i) and not pattern.startswith(('(?<=', '(?<!'), i):
            return 'named group (?<'
        if pattern.startswith('(?P', i):
            return 'python named group (?P'
        if ch in '+*?}' and i + 1 < len(pattern) and pattern[i + 1] == '+':
            return 'possessive quantifier'
        i += 1
    if '(?i)' in pattern and not pattern.startswith('(?i)'):
        return '(?i) must be at the start'
    try:
        re.compile(pattern)
    except re.error as e:
        return 'python re error: %s' % e
    return None

def validate():
    errs = []
    pats = [BIDI['re']] + [r['re'] for r in ARG_RULES] + [r['ctx'] for r in ARG_RULES if 'ctx' in r] + [r['re'] for r in PATH_RULES] + \
           [r for _, _, r in RMM] + [p['keyRe'] for p in POLICY_WEAK] + [p.get('nameRe') for p in POLICY_WEAK if p.get('nameRe')] + \
           [a['pathRe'] for a in INV_ALLOW] + [a['nameRe'] for a in INV_ALLOW] + [HOSTS_VENDOR_RE, ROOTCA_BAD_RE, ROOTCA_INSPECT_RE, DEFAULT_SHARES_RE, KEEP_SHARES_RE, PROC_DEFENDER_RE] + \
           [w['cmdRe'] for w in WMI_BENIGN if 'cmdRe' in w] + [n['re'] for n in PIPES['names']]
    for p in pats:
        e = check_portable(p)
        if e: errs.append('%s: %s' % (e, p))
    ids = [r['id'] for r in ARG_RULES]
    if len(ids) != len(set(ids)): errs.append('duplicate arg rule id')
    errs += validate_asep()
    errs += validate_eol()
    errs += validate_proc()
    return errs

def validate_proc():
    """The table of processes Palisade does not end: every row complete, every name in one row only."""
    errs, seen_ids, seen_names = [], set(), {}
    for r in PROC_PROTECTED:
        tag = 'procProtected %s' % r.get('id')
        if not r.get('id') or r['id'] in seen_ids: errs.append('%s: id missing or used twice' % tag)
        seen_ids.add(r.get('id'))
        unknown = set(r) - {'id', 'where', 'names', 'why', 'ref'}
        if unknown: errs.append('%s: unknown fields %s' % (tag, sorted(unknown)))
        if r.get('where') not in PROC_WHERE: errs.append('%s: where %r' % (tag, r.get('where')))
        if not r.get('names'): errs.append('%s: no names' % tag)
        for n in r.get('names', []):
            if n != n.strip().lower() or any(ord(ch) > 126 or ord(ch) < 32 for ch in n): errs.append('%s: name %r is not lower-case ASCII' % (tag, n))
            if r.get('where') != 'nopath' and not n.endswith('.exe'): errs.append('%s: name %r is not a program file name' % (tag, n))
            if n in seen_names: errs.append('%s: name %r is also in row %s' % (tag, n, seen_names[n]))
            seen_names[n] = r.get('id')
        why = r.get('why', '')
        if not why or not why[0].isupper() or not why.endswith('.') or any(ord(ch) > 126 for ch in why): errs.append('%s: why is not a plain sentence' % tag)
        if r.get('ref') and not r['ref'].startswith('https://'): errs.append('%s: ref is not an https link' % tag)
    return errs

def validate_eol():
    import datetime
    errs, seen = [], set()
    for e in EOL:
        tag = 'eol %s' % e.get('id')
        if e['id'] in seen: errs.append('%s: duplicate id' % tag)
        seen.add(e['id'])
        unknown = set(e) - {'id', 'kind', 'product', 're', 'end', 'ends', 'approx', 'ref'}
        if unknown: errs.append('%s: unknown fields %s' % (tag, sorted(unknown)))
        if e.get('kind') not in ('program', 'appx'): errs.append('%s: kind %r' % (tag, e.get('kind')))
        if not e.get('product') or any(ord(ch) > 126 for ch in e.get('product', '')): errs.append('%s: product' % tag)
        if ('end' in e) == ('ends' in e): errs.append('%s: exactly one of end and ends' % tag)
        x = check_portable(e.get('re', '('))
        if x: errs.append('%s: %s' % (tag, x))
        elif not e['re'].startswith('(?i)^'): errs.append('%s: the pattern starts at the beginning of the name' % tag)
        elif ('ends' in e) != (re.compile(e['re']).groups > 0): errs.append('%s: capture groups and "ends" go together' % tag)
        for d in ([e['end']] if 'end' in e else list(e.get('ends', {}).values())):
            try: datetime.date.fromisoformat(d)
            except ValueError: errs.append('%s: date %r' % (tag, d))
        if e.get('ref') and not e['ref'].startswith('https://'): errs.append('%s: ref is not an https link' % tag)
    return errs


def asep_removals(a):
    """Every (key path, value name) an entry can offer to change, with 'Sample' standing for a name it does not fix."""
    if a.get('act') not in ('remove', 'reset'):
        return []
    out = []
    for k in a.get('keys', []):
        paths = [k]
        if a.get('mode') == 'subsubkeys':
            paths = [k + '\\Sample\\' + (a['mid'] + '\\' if a.get('mid') else '') + 'Sample']
        elif a.get('mode') in ('subkeys', 'subvalues'):
            paths = [] if a.get('deepOnly') else [k + '\\Sample']
            if a.get('deep'):
                paths.append(k + '\\Sample\\' + a['deep'])
        names = a.get('names') or ['Sample']
        if a.get('mode') in ('values', 'subvalues'):
            names = ['Sample', '']
        out += [(pth, n) for pth in paths for n in names]
    return out


def validate_asep():
    # Every watched location is well formed, and every value it offers to change is one the journal allowlist
    # accepts: a removal the allowlist refuses could be applied and then never restored.
    errs, seen = [], set()
    for a in ASEP:
        tag = 'asep %s' % a.get('id')
        if a['id'] in seen: errs.append('%s: duplicate id' % tag)
        seen.add(a['id'])
        for f in ('label', 'keys', 'mode', 'names', 'kind', 'trust', 'sev', 'act', 'attack', 'check', 'why', 'ref'):
            if f not in a: errs.append('%s: field %s is missing' % (tag, f))
        unknown = set(a) - {'id', 'label', 'keys', 'mode', 'names', 'deep', 'split', 'kind', 'trust', 'sev', 'sevSigned', 'sevWritable',
                            'normalRe', 'normalRawRe', 'skipSubRe', 'act', 'reset', 'note', 'attack', 'check', 'why', 'ref',
                            'datum', 'each', 'skipNameRe', 'packed', 'hideStock', 'bare', 'signedAnywhere', 'stock', 'dllValue',
                            'onlySubRe', 'deepOnly', 'mid', 'depth', 'missingOk'}
        if unknown: errs.append('%s: unknown fields %s' % (tag, sorted(unknown)))
        mode, kind, trust, act = a.get('mode'), a.get('kind'), a.get('trust'), a.get('act')
        if 'dllValue' in a and (mode != 'subkeys' or kind != 'cmd' or act != 'none' or 'each' in a or 'split' in a or a.get('datum', 'data') != 'data'
                                or not re.match(r'^[A-Za-z0-9]+$', str(a['dllValue'])) or a['dllValue'].lower() in [n.lower() for n in a.get('names', [])]):
            errs.append('%s: dllValue %r needs mode subkeys, kind cmd, act none, no each or split, and a value name of its own' % (tag, a['dllValue']))
        if mode not in ASEP_MODES: errs.append('%s: mode %r' % (tag, mode))
        if kind not in ASEP_KINDS: errs.append('%s: kind %r' % (tag, kind))
        if trust not in ASEP_TRUST: errs.append('%s: trust %r' % (tag, trust))
        if act not in ASEP_ACTS: errs.append('%s: act %r' % (tag, act))
        if a.get('check') not in ASEP_CHECKS: errs.append('%s: check %r is not one New-PlWatchedItem can tag' % (tag, a.get('check')))
        if a.get('sev') not in ('Low', 'Medium', 'High', 'Critical'): errs.append('%s: sev %r' % (tag, a.get('sev')))
        if 'sevSigned' in a and (a['sevSigned'] not in ('Low', 'Medium') or trust != 'signed'): errs.append('%s: sevSigned %r needs trust signed' % (tag, a['sevSigned']))
        if 'sevWritable' in a and (a['sevWritable'] not in ('High', 'Critical') or kind not in ('cmd', 'dll', 'clsid')):
            errs.append('%s: sevWritable %r needs a kind with a file' % (tag, a['sevWritable']))
        if trust != 'none' and kind not in ('cmd', 'dll', 'clsid'): errs.append('%s: trust %s needs a kind with a signature' % (tag, trust))
        if mode in ('value', 'subkeys', 'subsubkeys', 'tree', 'special') and not a.get('names'): errs.append('%s: mode %s needs names' % (tag, mode))
        if mode in ('values', 'subvalues') and a.get('names'): errs.append('%s: mode %s reads every value, names must be empty' % (tag, mode))
        if len(set(n.lower() for n in a.get('names', []))) != len(a.get('names', [])): errs.append('%s: duplicate names' % tag)
        if 'deep' in a and (mode not in ('subvalues', 'subkeys') or not re.match(r'^[A-Za-z0-9 ]+(?:\\[A-Za-z0-9 ]+){0,2}$', a['deep'])): errs.append('%s: deep %r' % (tag, a['deep']))
        if 'deepOnly' in a and (a['deepOnly'] is not True or 'deep' not in a): errs.append('%s: deepOnly needs deep' % tag)
        if 'mid' in a and (mode != 'subsubkeys' or not re.match(r'^[A-Za-z0-9 ]+$', a['mid'])): errs.append('%s: mid %r needs mode subsubkeys' % (tag, a['mid']))
        if (mode == 'tree') != ('depth' in a) or ('depth' in a and a['depth'] not in (1, 2, 3, 4)): errs.append('%s: mode tree and a depth of 1 to 4 go together' % tag)
        if mode == 'tree' and act != 'none': errs.append('%s: mode tree needs act none (its keys have no fixed layout to journal)' % tag)
        datum = a.get('datum', 'data')
        if datum not in ASEP_DATUM: errs.append('%s: datum %r' % (tag, datum))
        if datum == 'name' and mode not in ('values', 'subvalues'): errs.append('%s: datum name needs a mode that reads every value' % tag)
        if datum in ('key', 'keyor') and (mode != 'subkeys' or a.get('names') != [''] or kind != 'clsid' or 'deep' in a):
            errs.append('%s: datum %s needs mode subkeys, names [\'\'], kind clsid and no deep' % (tag, datum))
        # A value that is not the whole content of one registry value cannot be put right by removing that value.
        if (datum != 'data' or 'each' in a or a.get('packed')) and act != 'none': errs.append('%s: datum, each and packed need act none' % tag)
        if 'each' in a and (not a['each'] or datum != 'data' or 'split' in a or any(ord(ch) > 126 or ord(ch) < 32 for ch in a['each'])):
            errs.append('%s: each %r' % (tag, a['each']))
        if 'skipNameRe' in a and mode not in ('values', 'subvalues'): errs.append('%s: skipNameRe needs a mode that reads every value' % tag)
        if 'packed' in a and (a['packed'] is not True or kind != 'dll' or datum != 'data'): errs.append('%s: packed needs kind dll' % tag)
        if 'missingOk' in a and (a['missingOk'] is not True or trust == 'none'): errs.append('%s: missingOk needs a trust rule' % tag)
        if 'hideStock' in a and (a['hideStock'] is not True or trust == 'none'): errs.append('%s: hideStock needs a trust rule (with trust none everything is flagged)' % tag)
        if 'bare' in a and (a['bare'] != 'system' or kind != 'dll'): errs.append('%s: bare %r needs kind dll' % (tag, a['bare']))
        if 'signedAnywhere' in a and (a['signedAnywhere'] is not True or trust != 'signed'): errs.append('%s: signedAnywhere needs trust signed' % tag)
        if 'split' in a and (len(a['split']) != 1 or kind != 'cmd'): errs.append('%s: split %r' % (tag, a['split']))
        for st in a.get('stock', []):
            under = [k for k in a.get('keys', []) if st.get('key', '').lower().startswith(k.lower() + '\\')]
            if (mode != 'subkeys' or set(st) != {'key', 'data'} or not under or '\\' in st['key'][len(under[0]) + 1:]
                    or not isinstance(st['data'], str) or not st['data'] or st['data'] != st['data'].strip()):
                errs.append('%s: stock %r needs mode subkeys, a subkey of one of its keys and the data as stored' % (tag, st))
        if (act == 'reset') != ('reset' in a): errs.append('%s: act reset and the reset value go together' % tag)
        if 'reset' in a and (a['reset'].get('type') not in ('String', 'ExpandString') or not a['reset'].get('data') or mode != 'value' or len(a.get('names', [])) != 1):
            errs.append('%s: reset needs a type, data and one named value' % tag)
        if 'reset' in a and 'normalRe' in a and not re.search(strip_flags(a['normalRe']), expand_sample(a['reset']['data']), re.I):
            errs.append('%s: the reset value is not content normalRe accepts' % tag)
        if act == 'none' and not a.get('note'): errs.append('%s: act none needs a note that says how the entry is removed' % tag)
        if mode == 'special' and a['id'] not in ('netprovider',): errs.append('%s: no code reads this special entry' % tag)
        if not re.match(r'^T\d{4}(\.\d{3})?$', a.get('attack', '')): errs.append('%s: attack %r' % (tag, a.get('attack')))
        if a.get('ref') and not a['ref'].startswith('https://'): errs.append('%s: ref is not an https link' % tag)
        if not a.get('keys'): errs.append('%s: no keys' % tag)
        for k in a.get('keys', []):
            if not re.match(r'^HK(LM|CU)\\[^\\].*[^\\]$', k): errs.append('%s: key %r' % (tag, k))
        if len(set(k.lower() for k in a.get('keys', []))) != len(a.get('keys', [])): errs.append('%s: duplicate keys' % tag)
        if 'skipSubRe' in a and mode not in ('subkeys', 'subvalues'): errs.append('%s: skipSubRe needs a mode that reads subkeys' % tag)
        if 'onlySubRe' in a and mode not in ('subkeys', 'subvalues', 'subsubkeys'): errs.append('%s: onlySubRe needs a mode that reads subkeys' % tag)
        for f in ('normalRe', 'normalRawRe', 'skipSubRe', 'skipNameRe', 'onlySubRe'):
            if f in a:
                e = check_portable(a[f])
                if e: errs.append('%s: %s: %s' % (tag, e, a[f]))
        if 'reset' in a and 'normalRawRe' in a and not re.search(strip_flags(a['normalRawRe']), a['reset']['data'], re.I):
            errs.append('%s: the reset value is not content normalRawRe accepts' % tag)
        for f in ('why', 'label', 'note'):
            if any(ord(ch) > 126 or ord(ch) < 32 for ch in a.get(f, '')): errs.append('%s: %s is not printable ASCII' % (tag, f))
        if a.get('why', '').endswith('.'): errs.append('%s: why is a reason in a list, without a full stop' % tag)
        for path, name in asep_removals(a):
            if not any(re.search(strip_flags(x['pathRe']), path, re.I) and re.search(strip_flags(x['nameRe']), name, re.I) for x in INV_ALLOW):
                errs.append('%s: changing %s [%s] is not covered by the journal allowlist' % (tag, path, name))
    # The snapshot-only list: well formed, and no place that a row already reads (it would be recorded twice).
    ids = set(seen)
    for x in ASEP_EXTRA:
        tag = 'asepExtra %s' % x.get('id')
        if x['id'] in ids: errs.append('%s: duplicate id' % tag)
        ids.add(x['id'])
        if set(x) != {'id', 'label', 'keys', 'mode', 'names'} and set(x) != {'id', 'label', 'keys', 'mode', 'names', 'deep'}: errs.append('%s: fields %s' % (tag, sorted(x)))
        if x.get('mode') not in ('value', 'values', 'subkeys', 'subvalues', 'subsubkeys'): errs.append('%s: mode %r' % (tag, x.get('mode')))
        if x.get('mode') in ('value', 'subkeys', 'subsubkeys') and not x.get('names'): errs.append('%s: mode %s needs names' % (tag, x.get('mode')))
        if x.get('mode') in ('values', 'subvalues') and x.get('names'): errs.append('%s: names must be empty' % tag)
        for k in x.get('keys', []):
            if not re.match(r'^HK(LM|CU)\\[^\\].*[^\\]$', k): errs.append('%s: key %r' % (tag, k))
        if any(ord(ch) > 126 or ord(ch) < 32 for ch in x.get('label', '')): errs.append('%s: label is not printable ASCII' % tag)
    # No two entries read the same value of the same key: the item would be listed twice.
    claimed = {}
    for a in ASEP + ASEP_EXTRA:
        for k in a.get('keys', []):
            for n in (a.get('names') or ['*']):
                depth = {'subkeys': 1, 'subvalues': 1, 'subsubkeys': 2, 'tree': 10 + a.get('depth', 0)}.get(a.get('mode'), 0)
                key = (k.lower(), depth, n.lower())
                if key in claimed: errs.append('asep %s and %s both read %s [%s]' % (claimed[key], a['id'], k, n))
                claimed[key] = a['id']
    return errs


def expand_sample(text):
    """Expansion of the two variables a reset value may use, for the check that a reset value is 'normal' content."""
    return text.replace('%USERPROFILE%', 'C:\\Users\\sample').replace('%ProgramData%', 'C:\\ProgramData')


def strip_flags(pattern):
    return pattern[4:] if pattern.startswith('(?i)') else pattern

if __name__ == '__main__':
    errs = validate()
    if errs:
        print('\n'.join(errs)); sys.exit(1)
    path = pathlib.Path(__file__).resolve().parent.parent / 'gen' / 'rules.json'
    path.write_bytes((json.dumps(RULES, indent=1, ensure_ascii=True) + '\n').encode('ascii'))
    print('argRules %d, pathRules %d, rmm %d, policyWeak %d -> %s (%d bytes)' % (
        len(ARG_RULES), len(PATH_RULES), len(RMM), len(POLICY_WEAK), path, path.stat().st_size))
