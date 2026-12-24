#!/usr/bin/env python3
"""
Startup locations that a stock Windows leaves empty or with one known content, network providers, and tasks
hidden from Task Scheduler: the Python port of the collectors in src/60_inventory.ps1 and a labelled corpus.

PowerShell does not run in the build sandbox, so the collectors (Get-PlWatchedItems, Get-PlNetworkProviderItems,
Get-PlHiddenTaskItems) and what they call (New-PlWatchedItem, Get-PlWatchedVerdict, Measure-PlInvItem,
Get-PlExecutablePath, Get-PlPayloadPath, Resolve-PlBarePath, Resolve-PlClassId, Get-PlComServerPath) are ported
here, over the same rules data (gen/rules.json). Each corpus case is a small registry with the signatures of
the files it names, and a label written by hand: which items must be flagged at which severity, which must be
listed without a flag, and nothing else may be listed.

  positive   content of the kind the cited reporting describes: must be flagged
  negative   what a stock Windows or ordinary software leaves there: must not be flagged
  review     ordinary software that is reported on purpose, at the lower severity given
  variation  a positive or negative written another way (case, quotes, variables, 32-bit key): same verdict
  gap        an evasion this version is known to miss; kept so that the miss is on record

Rules checked:
  S1  every case gets exactly the labelled verdict (flagged items with severity, quiet items, nothing else)
  S2  every row of the table has a case that flags it and a case that does not
  S3  a flagged item of a row with act "remove" or "reset" offers that action, on a value the journal allowlist
      accepts; a row with act "none" offers none and carries its note
  S4  every flagged item is reported under the check of its row, and under no check outside the feeds table
  S5  no label of the table matches a remote-access rule (it would tag every item as a remote access tool)
  S6  the corpus tells a wrong rule from the right one: each of the deliberately wrong variants W1 to W20
      must fail at least one case

    python3 tests/asep_harness.py            # run the checks
    python3 tests/asep_harness.py --corpus   # also write tests/asep_corpus.json for tests/Watched.Tests.ps1
"""
import argparse
import base64
import copy
import json
import ntpath
import pathlib
import re
import sys
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_rules as tr  # noqa: E402  (the mirror of the heuristics: arg_hits, path_class, rmm_match, inv_allowed)

RULES = tr.rules
ASEP = RULES['asep']
ENTRY = {a['id']: a for a in ASEP}
MAXCMD = 32767
LIMIT = 2000
SEV_RANK = {'Critical': 5, 'High': 4, 'Medium': 3, 'Low': 2, 'Info': 1, 'None': 0}
RANK_SEV = {5: 'Critical', 4: 'High', 3: 'Medium', 2: 'Low', 1: 'Info'}
ARG_W = {r['id']: r['w'] for r in RULES['argRules'] + RULES['countRules']}
LOLBINS = set(RULES['lolbins'])
WRITABLE = set(RULES['userWritableClasses'])
TREE = 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree'

# The machine the port stands on. Cases use only variables whose expansion has the same path class on any PC.
ENV = {
    'SystemRoot': 'C:\\Windows', 'windir': 'C:\\Windows', 'SystemDrive': 'C:', 'ProgramFiles': 'C:\\Program Files',
    'ProgramFiles(x86)': 'C:\\Program Files (x86)', 'ProgramData': 'C:\\ProgramData', 'ALLUSERSPROFILE': 'C:\\ProgramData',
    'PUBLIC': 'C:\\Users\\Public', 'USERPROFILE': 'C:\\Users\\alice', 'APPDATA': 'C:\\Users\\alice\\AppData\\Roaming',
    'LOCALAPPDATA': 'C:\\Users\\alice\\AppData\\Local',
}
# Bare names the cases rely on Windows having in System32 (and SysWOW64), and in the Windows folder.
SYSTEM32 = {'wermgr.exe', 'regsvr32.exe', 'rundll32.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe'}
WINDOWS_DIR = {'explorer.exe'}

PROBLEMS = []


def problem(rule, msg):
    PROBLEMS.append('%s  %s' % (rule, msg))


# ------------------------------------------------------------------ the fake registry of a case
class Reg:
    """A registry made of the keys of one case: [{'key': path, 'values': [[name, type, data], ...]}, ...]."""

    def __init__(self, keys):
        self.keys = {}
        self.case = {}
        for k in keys:
            low = k['key'].lower()
            self.case[low] = k['key']
            self.keys.setdefault(low, [])
            self.keys[low] += [tuple(v) for v in k.get('values', [])]

    def exists(self, path):
        p = path.lower()
        return any(k == p or k.startswith(p + '\\') for k in self.keys)

    def subkeys(self, path):
        p = path.lower() + '\\'
        out, seen = [], set()
        for low in self.keys:
            if low.startswith(p):
                seg = self.case[low][len(p):].split('\\')[0]
                if seg.lower() not in seen:
                    seen.add(seg.lower())
                    out.append(seg)
        return out

    def values(self, path):
        # A text ends at its first NUL, for Windows and for Get-PlRegValues (1.33.0).
        return [{'Name': n, 'Type': t, 'Data': d.split('\0')[0] if isinstance(d, str) else d} for (n, t, d) in self.keys.get(path.lower(), [])]

    def state(self, path, name):
        for (n, t, d) in self.keys.get(path.lower(), []):
            if n.lower() == name.lower():
                return {'Exists': True, 'Type': t, 'Data': d}
        return {'Exists': False, 'Type': None, 'Data': None}

    def value(self, path, name, default=None, env=None):
        st = self.state(path, name)
        if not st['Exists']:
            return default
        if isinstance(st['Data'], str):
            st['Data'] = st['Data'].split('\0')[0]
        if st['Type'] == 'ExpandString':
            return expand_env(st['Data'], env)
        return st['Data']


# ------------------------------------------------------------------ port: helpers
def expand_env(text, env=None):
    table = {k.lower(): v for k, v in (env or ENV).items()}

    def rep(m):
        v = table.get(m.group(1).lower())
        return v if v is not None else m.group(0)
    return re.sub(r'%([^%]+)%', rep, text)


def plain_path(path):
    """ConvertTo-PlPlainPath: the path as Windows reads it (1.32.0)."""
    p = path
    if not p or not re.search(r'[/]|\\\.|^\\|.\\\\', p):
        return p
    if re.match(r'^(?:[A-Za-z]:|[\\/]{2}|\\\?\?\\)', p):
        p = p.replace('/', '\\')
    if re.match(r'^\\(?:\\[?.]|\?\?)\\', p):
        rest = p[4:]
        if re.match(r'(?i)^UNC\\', rest):
            p = '\\\\' + rest[4:]
        elif re.match(r'^[A-Za-z]:\\', rest):
            p = rest
    if not re.match(r'^[A-Za-z]:\\', p) or not re.search(r'\\\.{0,2}\\|\\\.{1,2}$', p):
        return p
    keep = []
    for seg in p[3:].split('\\'):
        if seg in ('', '.'):
            continue
        if seg == '..':
            if keep:
                keep.pop()
            continue
        keep.append(seg)
    return p[:3] + '\\'.join(keep)


def network_path(path):
    """Test-PlNetworkPath."""
    return bool(path) and plain_path(path).startswith('\\\\')


def on_disk(path):
    """Test-PlOnDisk for the files of Windows that the cases rely on; no other file of a case is on the disk."""
    m = re.match(r'^c:\\windows\\(?:(system32|syswow64)\\)?([^\\]+)$', path.lower().replace('/', '\\'))
    return bool(m) and m.group(2) in (SYSTEM32 if m.group(1) else WINDOWS_DIR)


ARGUMENT_RE = re.compile(r'\s(?:[/"]|-\w|[A-Za-z]:[\\/]|\\\\)')


def program_without_extension(text, found):
    """Get-PlProgramWithoutExtension."""
    m = re.match(r'^[^\s\\/:"]+(?=\s|$)', text)
    if m:
        word = m.group(0)
        if found == word:
            return ''
        if not found or ARGUMENT_RE.search(found) or '\\' in resolve_bare_path(word):
            return word
        return ''
    if found and (not ARGUMENT_RE.search(found) or network_path(text) or on_disk(found)):
        return ''
    if network_path(text):
        return ''
    for e in [x.start() for x in re.finditer(r'\s+', text)][:32] + [len(text)]:
        cand = text[:e]
        if re.match(r'^[^.]+$', leaf_name(cand)) and on_disk(cand + '.exe'):
            return cand + '.exe'
    return ''


def executable_path(command, env=None):
    c = command.split('\0')[0][:MAXCMD].strip()
    if not c:
        return ''
    c = expand_env(c, env)
    if c.startswith('\\??\\'):
        c = c[4:]
        if re.match(r'(?i)^UNC\\', c):
            c = '\\\\' + c[4:]
    if re.match(r'(?i)^\\SystemRoot\\', c):
        c = ENV['SystemRoot'] + c[11:]
    elif re.match(r'(?i)^(?:system32|syswow64)\\', c):
        c = ENV['SystemRoot'] + '\\' + c
    if c.startswith('"'):
        end = c.find('"', 1)
        q = plain_path(c[1:end] if end > 1 else c.strip('"'))
        if re.match(r'^[A-Za-z]:\\(?:.*\\)?[^\\.]+$', q) and not on_disk(q) and on_disk(q + '.exe'):
            q += '.exe'
        return q
    m = re.match(r'^(.*?\.(?:exe|com|dll|sys|bat|cmd|ps1|vbs|js|scr|cpl|ocx|msc|hta))(?=[\s,]|$)', c, re.I)
    found = m.group(1) if m else ''
    if not found or re.search(r'\s', found):
        short = program_without_extension(c, found)
        if short:
            return plain_path(short)
    if found:
        return plain_path(found)
    sp = c.find(' ')
    if sp > 0:
        c = c[:sp]
    return plain_path(c)


def path_chars_ok(path):
    return bool(path) and not re.search(r'[\x00-\x1F"<>|]', path)


def leaf_name(path):
    i = max(path.rfind('\\'), path.rfind('/'), path.rfind(':'))
    return path if i < 0 else path[i + 1:]


def resolve_bare_path(path, wow=False):
    if not path or '\\' in path or not path_chars_ok(path):
        return path
    name = path
    if not re.search(r'\.[A-Za-z0-9]{2,4}$', name):
        name += '.exe'
    if name.lower() in SYSTEM32:
        return ('C:\\Windows\\SysWOW64\\' if wow else 'C:\\Windows\\System32\\') + name
    if name.lower() in WINDOWS_DIR:
        return 'C:\\Windows\\' + name
    return path


def ps_payload_patterns():
    """The payload patterns, read from the source: the port of the search below runs the ones Palisade runs."""
    src = (HERE.parent / 'src' / '60_inventory.ps1').read_text(encoding='ascii')

    def text_of(name):
        return re.search(r"\$script:" + name + r" = '((?:[^']|'')*)'", src).group(1).replace("''", "'")
    start, ext = text_of('PlPathStart'), text_of('PlPayloadExt')
    return {'main': text_of('PlPayloadRe').format(start, ext), 'single': text_of('PlPayloadSingleRe').format(start, ext),
            'first': text_of('PlPayloadFirstRe').format(start), 'name': text_of('PlPayloadNameRe').format(ext)}


def ps_name_list(name):
    src = (HERE.parent / 'src' / '60_inventory.ps1').read_text(encoding='ascii')
    return re.findall(r"'([^']+)'", re.search(r'\$script:' + name + r' = @\(([^)]*)\)', src).group(1))


PAYLOAD_RES = {k: re.compile(v) for k, v in ps_payload_patterns().items()}
LOADERS = ps_name_list('PlLoaders')
DLL_LOADERS = ps_name_list('PlDllLoaders')


def payload_path(command, env=None, program=''):
    """Get-PlPayloadPath: of the paths on the command line the one in the worst folder, the first of equals."""
    if not command:
        return ''
    text = expand_env(command, env)[:MAXCMD]
    if program == 'cmd.exe':
        text = text.replace('^', '')
    if program == 'explorer.exe' and re.search(r'(?i)/select\b', text):
        return ''
    best, most = '', -1
    passes = ['main'] + (['single'] if "'" in text else []) + (['first'] if program in LOADERS else []) + ['name']
    for name in passes:
        if name == 'name' and best:
            break
        for m in PAYLOAD_RES[name].finditer(text):
            v = m.group(1) if (PAYLOAD_RES[name].groups == 1 or m.group(1) is not None) else m.group(2)
            if program and m.start() <= 1 and leaf_name(v).lower() in (program, re.sub(r'\.exe$', '', program)):
                continue
            if name == 'name' and re.match(r'^[A-Za-z]{2,}://[^/]*$', v):
                continue
            v = plain_path(v)
            leaf = leaf_name(v)
            cls = tr.path_class(v)
            if leaf.lower() in LOLBINS and ('\\' not in v or windows_place(v, cls)):
                continue
            if name == 'first' and program in DLL_LOADERS and re.match(r'^[^.]+$', leaf):
                v += '.dll'
            if path_weight(cls) > most:
                best, most = v, path_weight(cls)
            if name == 'first':
                break
    return best


def path_weight(cls):
    for r in RULES['pathRules']:
        if r['cls'] == cls:
            return r['w']
    return 0


def sig_of(path, sigs):
    """Signature of a file as the case states it, by file name; a file the case does not name is not on disk."""
    if network_path(path):
        return ('Unknown', '', '')
    if not path_chars_ok(path) or not re.match(r'^(?:[A-Za-z]:|[\\/])', path):
        return ('Missing', '', '')
    s = sigs.get(leaf_name(path).lower())
    if s is None:
        return ('Missing', '', '')
    return tuple(s) if isinstance(s, (list, tuple)) else (s, '', '')


def new_item(kind, name, path='', command='', location=''):
    return {'Kind': kind, 'Name': name, 'Path': path, 'Command': command[:MAXCMD], 'Location': location, 'Detail': '', 'State': '',
            'Origin': '', 'Publisher': '', 'Company': '', 'PathClass': '', 'Payload': '', 'Score': 0, 'MinSevRank': 0, 'Severity': 'Info',
            'Reasons': [], 'Findings': [], 'Actions': [], 'NonDefault': False, 'RunsOther': False}


def add_reason(it, weight, why):
    it['Score'] += weight
    it['Reasons'].append('%s [+%d]' % (why, weight) if weight > 0 else why)


def set_min_severity(it, sev, why=''):
    it['MinSevRank'] = max(it['MinSevRank'], SEV_RANK.get(sev, 0))
    if why:
        it['Reasons'].append(why)


def add_finding(it, check):
    if check not in it['Findings']:
        it['Findings'].append(check)


def windows_place(path, cls):
    """Test-PlWindowsPlace: the folders Windows installs its programs to (1.26.4)."""
    wp = RULES['windowsPlaces']
    return cls in wp['classes'] or re.search(wp['re'], path) is not None


def default_windows(it):
    """Test-PlDefaultWindows: a program of Windows in its place (1.26.4)."""
    if it['Origin'] != 'Windows' or it['RunsOther']:
        return False
    if not it['PathClass']:
        return True
    return windows_place(it['Path'], it['PathClass'])


def measure(it, persistence, sigs, env=None):
    path = it['Path']
    if re.search(RULES['bidi']['re'], it['Name'] + '\n' + path + '\n' + it['Command']):
        add_reason(it, RULES['bidi']['w'], RULES['bidi']['why'])
    if path and '\\' in path:
        origin, signer, company = sig_of(path, sigs)
        it['Origin'], it['Publisher'], it['Company'] = origin, signer, company
        w = RULES['sigWeights'].get(origin, 0)
        if w > 0:
            add_reason(it, w, origin)
        if re.match(r'^[A-Za-z]:[^:]+:', path):
            add_reason(it, RULES['ads']['w'], RULES['ads']['why'])
        cls = tr.path_class(path)
        it['PathClass'] = cls
        if path_weight(cls) > 0:
            add_reason(it, path_weight(cls), 'Runs from ' + cls)
        if origin == 'Windows' and not windows_place(path, cls):
            add_reason(it, RULES['windowsPlaces']['w'], RULES['windowsPlaces']['why'])
    elif path:
        # No PATH and no App Paths in the worlds of this model: the name is found nowhere.
        it['Origin'], it['PathClass'] = 'Unknown', 'Unknown'
        if re.match(r'(?i)^(?:https?|ftp)://', path):
            add_reason(it, 30, 'Loaded from an address')
        elif persistence:
            add_reason(it, 10, 'Program named without a folder')
    cmd = it['Command']
    if cmd:
        hits = tr.arg_hits(cmd)
        for h in hits:
            add_reason(it, ARG_W[h], h)
        exe = leaf_name(path).lower() if path else ''
        if exe in LOLBINS or exe in RULES['openers']:
            payload = payload_path(cmd, env, exe)
            own = True
            if payload:
                it['Payload'] = payload
                pc = tr.path_class(payload)
                if path_weight(pc) > 0:
                    add_reason(it, path_weight(pc), 'Payload in ' + pc)
                own = pc in ('System', 'Windows')
                if re.search(r'(?i)\.(?:dll|exe|com|pif|cpl|ocx|scr|sys)$', payload) or exe in DLL_LOADERS:
                    po = sig_of(payload, sigs)[0]
                    w3 = RULES['sigWeights'].get(po, 0)
                    if w3 > 0:
                        add_reason(it, w3, 'Payload signature')
                    if po in ('Unsigned', 'Untrusted', 'Invalid', 'ThirdParty', 'ThirdParty-WHQL'):
                        own = False
                if re.match(r'^[A-Za-z]:[^:]+:', payload):
                    add_reason(it, RULES['ads']['w'], 'Payload: ' + RULES['ads']['why'])
            stock = {r['id'] for r in RULES['argRules'] if r.get('stock')}
            it['RunsOther'] = (not own) or any(h not in stock for h in hits) or (bool(hits) and not payload)
            if persistence and exe in LOLBINS:
                add_reason(it, 10, 'Persistence entry launches ' + exe)
                if hits:
                    add_reason(it, 15, 'Suspicious arguments in a persistence entry')
    if tr.rmm_match(' '.join([it['Name'], path, it['Publisher'], it['Company']])) is not None:
        set_min_severity(it, 'Medium', 'Remote access tool')
        add_finding(it, 'RA-RMM')


def severity_from_score(score):
    for b in RULES['severityBands']:
        if score >= b['min']:
            return b['sev']
    return 'Info'


def complete(it):
    rank = max(max(SEV_RANK[severity_from_score(it['Score'])], 1), it['MinSevRank'])
    it['Severity'] = RANK_SEV[rank]
    return it


# ------------------------------------------------------------------ the parsers on their own
# (command line, program): what Windows runs. Negatives are the lines whose answer must stay what it was.
PROGRAM_CASES = [
    ('C:/Users/Public/evil.exe -x', 'C:\\Users\\Public\\evil.exe'),
    ('"C:/Users/Public/evil.exe" -x', 'C:\\Users\\Public\\evil.exe'),
    ('\\\\?\\C:\\Users\\Public\\evil.exe', 'C:\\Users\\Public\\evil.exe'),
    ('"\\\\.\\C:\\Users\\Public\\evil.exe" /s', 'C:\\Users\\Public\\evil.exe'),
    ('C:\\Windows\\System32\\..\\..\\Users\\Public\\evil.exe', 'C:\\Users\\Public\\evil.exe'),
    ('C:\\Windows\\.\\Temp\\\\evil.exe', 'C:\\Windows\\Temp\\evil.exe'),
    ('\\??\\UNC\\srv\\share\\evil.exe', '\\\\srv\\share\\evil.exe'),
    ('//srv/share/evil.exe', '\\\\srv\\share\\evil.exe'),
    ('cmd /c C:\\Users\\Public\\evil.exe', 'cmd'),
    ('rundll32 C:\\Users\\Public\\evil.dll,Run', 'rundll32'),
    ('mshta evil.hta', 'mshta'),
    ('C:\\Windows\\System32\\cmd /c C:\\Users\\Public\\evil.exe', 'C:\\Windows\\System32\\cmd.exe'),
    ('"C:\\Windows\\System32\\cmd" /c C:\\Users\\Public\\evil.exe', 'C:\\Windows\\System32\\cmd.exe'),
    ('C:\\Windows\\System32\\cmd /c echo', 'C:\\Windows\\System32\\cmd.exe'),
    ('C:\\Program Files\\My App\\run.exe -k "C:\\x\\y.cfg"', 'C:\\Program Files\\My App\\run.exe'),
    ('C:\\Program Files\\Foo - Bar\\a.exe', 'C:\\Program Files\\Foo - Bar\\a.exe'),
    ('"C:\\Program Files\\App\\a.exe" /x', 'C:\\Program Files\\App\\a.exe'),
    ('%SystemRoot%\\system32\\svchost.exe -k netsvcs', 'C:\\Windows\\system32\\svchost.exe'),
    ('\\SystemRoot\\System32\\drivers\\a.sys', 'C:\\Windows\\System32\\drivers\\a.sys'),
    ('system32\\drivers\\a.sys', 'C:\\Windows\\system32\\drivers\\a.sys'),
    ('evil.exe -x', 'evil.exe'), ('evil -x', 'evil'), ('', ''),
    ('https://host/a.exe', 'https://host/a.exe'),
    ('C:\\Users\\Public\\evil.exe\0 C:\\Windows\\notepad.exe', 'C:\\Users\\Public\\evil.exe'), ('C:\\Users\\Public\\evil\0.txt', 'C:\\Users\\Public\\evil'),
]
PAYLOAD_LINES = [
    ('cmd.exe', 'cmd.exe /c C:\\Users\\Public\\evil.exe&calc', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c (C:\\Users\\Public\\evil.exe)', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c C:\\Users\\Public\\evil.exe>nul', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c C:\\Us^ers\\Pub^lic\\ev^il.exe', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c C:/Users/Public/evil.exe', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c "C:\\Program Files\\Good\\good.exe" & C:\\Users\\Public\\evil.exe', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c "start C:\\Users\\Public\\evil.exe"', 'C:\\Users\\Public\\evil.exe'),
    ('cmd.exe', 'cmd.exe /c C:\\Users\\Public\\cmd.exe', 'C:\\Users\\Public\\cmd.exe'),
    ('cmd.exe', '"C:\\Windows\\System32\\cmd.exe" /c C:\\Windows\\System32\\cscript.exe C:\\p\\q.wsf', 'C:\\p\\q.wsf'),
    ('powershell.exe', "powershell.exe -c & 'C:\\Users\\Public\\a b.ps1'", 'C:\\Users\\Public\\a b.ps1'),
    ('rundll32.exe', 'rundll32.exe C:\\Users\\Public\\evil.txt,Run', 'C:\\Users\\Public\\evil.txt'),
    ('rundll32.exe', 'rundll32.exe C:\\Users\\Public\\evil,Run', 'C:\\Users\\Public\\evil.dll'),
    ('rundll32.exe', '"C:\\Windows\\System32\\rundll32" "C:\\Users\\Public\\a b.dat",Run', 'C:\\Users\\Public\\a b.dat'),
    ('rundll32.exe', 'rundll32.exe C:\\Users\\Public\\evil.txt,Run C:\\Windows\\System32\\shell32.dll', 'C:\\Users\\Public\\evil.txt'),
    ('rundll32.exe', 'rundll32.exe C:\\Windows\\System32\\..\\..\\Users\\Public\\evil.dll,Run', 'C:\\Users\\Public\\evil.dll'),
    ('rundll32.exe', 'rundll32.exe "C:\\Users\\Public\\note.txt:evil.dll",Run', 'C:\\Users\\Public\\note.txt:evil.dll'),
    ('wscript.exe', 'wscript.exe //e:vbscript C:\\Users\\Public\\a.log', 'C:\\Users\\Public\\a.log'),
    ('explorer.exe', 'C:\\Windows\\explorer.exe /root,"C:\\Users\\Public\\evil.exe"', 'C:\\Users\\Public\\evil.exe'),
    ('mmc.exe', 'mmc.exe C:\\Users\\Public\\evil.msc', 'C:\\Users\\Public\\evil.msc'),
    ('explorer.exe', 'C:\\Windows\\explorer.exe /select,"C:\\Users\\a\\Downloads\\setup.exe"', ''),
    ('explorer.exe', 'C:\\Windows\\explorer.exe /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b} -Embedding', ''),
    ('msiexec.exe', 'msiexec.exe /i "C:\\Program Files\\V\\a.msi" /l*v C:\\Windows\\Temp\\a.log', 'C:\\Program Files\\V\\a.msi'),
    ('cmd.exe', 'cmd.exe /c C:\\a.exe.config', ''),
    ('cmd.exe', 'cmd.exe /c "C:\\dir with.exe\\notes.txt"', ''),
    ('cmd.exe', 'cmd.exe /c start https://example.com/a.js', ''),
    ('cmd.exe', 'cmd.exe /c start "" "https://example.com"', ''),
    ('cmd.exe', 'cmd.exe /c echo hi', ''),
]


def check_parsers():
    bad = []
    for cmd, want in PROGRAM_CASES:
        got = executable_path(cmd)
        if got != want:
            bad.append('P1 program of %r is %r, expected %r' % (cmd, got, want))
    for program, cmd, want in PAYLOAD_LINES:
        got = payload_path(cmd, None, program)
        if got != want:
            bad.append('P2 payload of %r is %r, expected %r' % (cmd, got, want))
    return bad


# ------------------------------------------------------------------ port: the collectors
def code_base_file(text):
    """ConvertFrom-PlCodeBase: the file an address names; an address of no file stays as it is."""
    t = text.strip()
    m = re.match(r'(?i)^file:([\\/]*)(.+)$', t)
    if not m:
        return t
    rest = m.group(2).replace('/', '\\')
    if re.match(r'^[A-Za-z][:|]\\', rest):
        rest = rest[0] + ':' + rest[2:]
    elif len(m.group(1)) >= 2:
        rest = '\\\\' + rest
    else:
        return t
    return urllib.parse.unquote(rest)


def resolve_class_id(text, reg, env=None, machine=False):
    t = text.strip().strip('"')
    guid = r'^\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$'
    if re.match(guid, t):
        return t
    if not re.match(r'^[A-Za-z0-9_.\-]{1,128}$', t):
        return ''
    roots = ('HKCU\\Software\\Classes\\', 'HKLM\\SOFTWARE\\Classes\\')
    for root in (roots[::-1] if machine else roots):
        c = str(reg.value(root + t + '\\CLSID', '', '', env)).strip()
        if re.match(guid, c):
            return c
    return ''


def com_server_path(class_id, reg, env=None, wow=False, machine=False):
    cid = class_id.strip()
    if not cid.startswith('{'):
        cid = '{' + cid + '}'
    roots = ['HKCU\\Software\\Classes\\CLSID\\', 'HKLM\\SOFTWARE\\Classes\\CLSID\\']
    if wow:
        roots = ['HKCU\\Software\\Classes\\WOW6432Node\\CLSID\\', 'HKLM\\SOFTWARE\\Classes\\WOW6432Node\\CLSID\\'] + roots
    if machine:
        # 1.33.0: what one user registers for the class must not hide what the computer registers.
        roots = [r for r in roots if r.startswith('HKLM')] + [r for r in roots if r.startswith('HKCU')]
    for root in roots:
        for sub in ('\\InprocServer32', '\\LocalServer32'):
            v = reg.value(root + cid + sub, '', None, env)
            if not v:
                continue
            exe = executable_path(str(v), env)
            if leaf_name(exe).lower() == 'mscoree.dll':
                cb = str(reg.value(root + cid + sub, 'CodeBase', '', env)).strip()
                if cb:
                    return code_base_file(cb)
            return exe
    return ''


def verdict(entry, origin='', score=0, path_class='', writable=False, has_target=True, payload_origin='', payload_class=''):
    why = entry['why']
    if entry['kind'] == 'clsid' and not has_target:
        return {'Flag': False, 'Severity': '', 'Why': 'The class is not registered, so nothing is loaded through this value alone'}
    sev = entry['sev']
    if entry.get('sevWritable') and writable:
        sev = entry['sevWritable']
    if origin == 'Missing' and entry.get('missingOk'):
        return {'Flag': False, 'Severity': '', 'Why': ''}
    trusted = False
    if entry['trust'] != 'none' and score < 15:
        accepted = ('Windows', 'Microsoft', 'ThirdParty', 'ThirdParty-WHQL') if entry['trust'] == 'signed' else ('Windows',)
        closed = ('System', 'Windows', 'ProgramFiles')
        trusted = origin in accepted or (origin == 'Missing' and path_class in closed)
        if trusted and payload_origin:
            trusted = payload_origin in accepted or (payload_origin == 'Missing' and payload_class in closed)
    if not trusted:
        return {'Flag': True, 'Severity': sev, 'Why': why}
    if entry.get('sevSigned') and origin != 'Windows':
        return {'Flag': True, 'Severity': entry['sevSigned'], 'Why': why}
    return {'Flag': False, 'Severity': '', 'Why': ''}


def remove_action(key, name, typ, check, title):
    return {'Label': 'Remove value', 'Path': key, 'Name': name, 'Type': typ, 'Exists': False, 'Data': None, 'CheckId': check, 'Title': title}


def watched_item(entry, key, name, typ, data, suffix, reg, sigs, env=None, verdict_fn=verdict, opts=None, kind_over=''):
    opts = opts or {}
    parts = data if isinstance(data, list) else [data]
    text = ' '.join(str(x) for x in parts).strip()
    if not text:
        return None
    expanded = expand_env(text, env).strip()
    for field, subject in (('normalRe', expanded), ('normalRawRe', text)):
        if entry.get(field) and re.search(entry[field], subject):
            return None
    if not opts.get('no_stock'):
        for st in entry.get('stock', []):
            if (opts.get('stock_any_key') or st['key'].lower() == key.lower()) and st['data'].lower() == text.lower():
                return None
    kind = entry['kind']
    bare = entry.get('bare', '')
    if kind_over == 'dll':
        kind, bare = 'dll', 'system'
    wow = re.search(r'(?i)\\WOW6432Node\\', key) is not None
    program = text
    if entry.get('split'):
        for part in text.split(entry['split'][0]):
            if part.strip():
                program = part.strip()
                break
    path = ''
    if kind == 'cmd':
        path = resolve_bare_path(executable_path(program, env), wow)
    elif kind == 'dll':
        path = resolve_bare_path(expand_env(program, env).strip().strip('"'), wow)
    elif kind == 'path':
        path = expanded.strip('"')
    elif kind == 'clsid':
        clsid = resolve_class_id(text, reg, env)
        if clsid:
            path = resolve_bare_path(com_server_path(clsid, reg, env, wow), wow)
        if key.upper().startswith('HKLM\\') and not opts.get('user_class_first'):
            # 1.33.0: of the user's and the computer's registration, the one with more against it.
            every = ''
            clsid = resolve_class_id(text, reg, env, True)
            if clsid:
                every = resolve_bare_path(com_server_path(clsid, reg, env, wow, True), wow)

            def against(p):
                if not p:
                    return -1
                if '\\' not in p:
                    return 100
                return RULES['sigWeights'].get(sig_of(p, sigs)[0], 0) + path_weight(tr.path_class(p))
            if every and every.lower() != path.lower() and against(every) >= against(path):
                path = every
    if (kind == 'dll' and path and '\\' not in path and bare == 'system' and path_chars_ok(path) and not opts.get('no_bare')
            and (key.upper().startswith('HKLM\\') or opts.get('bare_any_hive'))):
        if not re.search(r'\.[A-Za-z0-9]{2,4}$', path):
            path += '.dll'
        path = ('C:\\Windows\\SysWOW64\\' if wow else 'C:\\Windows\\System32\\') + path
    label = entry['label'] + (': ' + suffix if suffix else '')
    it = new_item('Persistence', label, path, text, '%s [%s]' % (key, name or '(default)'))
    if kind == 'path':
        cls = tr.path_class(path) if path else 'Unknown'
        it['PathClass'] = cls
        if path_weight(cls) > 0:
            add_reason(it, path_weight(cls), 'Points to ' + cls)
    else:
        measure(it, True, sigs, env)
    if kind == 'clsid' and leaf_name(path).lower() == 'scrobj.dll' and not opts.get('no_scriptlet'):
        add_reason(it, 40, 'script component')
    check = 'PERS-WINLOGON' if entry['check'] == 'PERS-WINLOGON' else 'PERS-ASEP'
    writable = it['PathClass'] in WRITABLE
    payload_origin = payload_class = ''
    if it['Payload']:
        payload_class = tr.path_class(it['Payload'])
        payload_origin = sig_of(it['Payload'], sigs)[0]
        writable = writable or payload_class in WRITABLE
    score = it['Score']
    if entry.get('signedAnywhere') and it['Origin'] in ('Windows', 'Microsoft', 'ThirdParty', 'ThirdParty-WHQL') and not opts.get('no_anywhere'):
        score -= path_weight(it['PathClass'])
    v = verdict_fn(entry, it['Origin'], score, it['PathClass'], writable, bool(path), payload_origin, payload_class)
    if not v['Flag'] and entry.get('hideStock') and (not path or it['Origin'] in ('Windows', 'Missing')) and not opts.get('no_hide'):
        return None
    if v['Flag']:
        set_min_severity(it, v['Severity'], v['Why'])
        add_finding(it, check)
    elif v['Why']:
        it['Reasons'].append(v['Why'])
    if entry['act'] == 'remove' and tr.inv_allowed(key, name):
        it['Actions'] = [remove_action(key, name, typ, check, 'Remove ' + label)]
    elif entry['act'] == 'reset' and tr.inv_allowed(key, name):
        it['Actions'] = [{'Label': 'Reset to the default folder', 'Path': key, 'Name': name, 'Type': entry['reset']['type'], 'Exists': True,
                          'Data': entry['reset']['data'], 'CheckId': check, 'Title': 'Reset ' + label}]
    if entry.get('note'):
        it['Detail'] = entry['note']
    it['NonDefault'] = not default_windows(it)
    return complete(it)


GUID_BRACED = r'^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$'
PACKED_RE = r'^(?:%[A-Za-z]{1,32}%|[A-Za-z]:)\\[\x20-\x7e]{1,500}\.[Dd][Ll][Ll]$'


def watched_places(entry, key, reg, opts=None):
    """Get-PlWatchedPlaces: the keys one row reads under one of its keys, as (path, tail), and whether the limit was passed."""
    opts = opts or {}
    mode = entry['mode']
    if mode in ('value', 'values'):
        return [(key, '')], False
    places = []
    over = False
    if mode == 'tree':
        level = [(key, '')]
        if not opts.get('tree_no_root'):
            places.append((key, ''))
        depth = 1 if opts.get('tree_one_level') else entry.get('depth', 1)
        for _ in range(depth):
            nxt = []
            for node, ntail in level:
                subs = reg.subkeys(node)[:LIMIT + 1]
                over = over or len(subs) > LIMIT
                for sub in subs[:LIMIT]:
                    if len(places) >= LIMIT:
                        over = True
                        break
                    pl = (node + '\\' + sub, (ntail + '\\' + sub) if ntail else sub)
                    places.append(pl)
                    nxt.append(pl)
            level = nxt
            if not level:
                break
        return places, over
    deep = '' if opts.get('no_deep') else entry.get('deep', '')
    deep_only = entry.get('deepOnly', False) and not opts.get('no_deep_only')
    mid = '' if opts.get('no_mid') else entry.get('mid', '')
    skip = entry.get('skipSubRe', '')
    only = '' if opts.get('no_only_sub') else entry.get('onlySubRe', '')
    subs = reg.subkeys(key)[:LIMIT + 1]
    over = len(subs) > LIMIT
    for sub in subs[:LIMIT]:
        if skip and re.search(skip, sub):
            continue
        if only and not re.search(only, sub):
            continue
        if mode == 'subsubkeys':
            at = sub + ('\\' + mid if mid else '')
            inner = reg.subkeys(key + '\\' + at)[:LIMIT + 1]
            over = over or len(inner) > LIMIT
            for s2 in inner[:LIMIT]:
                places.append((key + '\\' + at + '\\' + s2, at + '\\' + s2))
            continue
        if not (deep and deep_only):
            places.append((key + '\\' + sub, sub))
        if deep:
            places.append((key + '\\' + sub + '\\' + deep, sub + '\\' + deep))
    return places, over


def packed_path(typ, data):
    """ConvertFrom-PlPackedPath: the DLL path at the start of a Winsock catalog entry (data is base64, as the registry reader returns it)."""
    if typ != 'Binary' or not data:
        return ''
    try:
        raw = base64.b64decode(str(data), validate=True)
    except Exception:
        return ''
    n = 0
    while n < len(raw) and n < 520 and raw[n] != 0:
        n += 1
    if n < 5 or n >= 520:
        return ''
    text = ''.join(chr(c) if c < 128 else '?' for c in raw[:n])
    return text if re.match(PACKED_RE, text) else ''


def split_list(data, separators, over=None, limit=1000):
    """Split-PlWatchedList: the elements of a list value, each once, at most 1,000; more is noted in the list over."""
    out, seen = [], set()
    for d in (data if isinstance(data, list) else [data]):
        parts = [str(d)]
        for ch in separators:
            parts = [x for part in parts for x in part.split(ch)]
        for part in parts:
            t = part.strip()
            if not t or t.upper() in seen:
                continue
            if len(out) >= limit:
                if over is not None:
                    over.append(True)
                return out
            seen.add(t.upper())
            out.append(t)
    return out


def watched_content(entry, path, tail, reg, env=None, opts=None):
    """Get-PlWatchedContent: what one row reads at one place, as dicts Key, Name, Type, Data, Suffix."""
    opts = opts or {}
    mode = entry['mode']
    datum = entry.get('datum', 'data')
    if datum in ('key', 'keyor'):
        leaf = tail.split('\\')[-1]
        text = leaf
        if datum == 'keyor' and not opts.get('keyor_name_only'):
            dv = str(reg.value(path, '', '', env)).strip()
            if re.match(GUID_BRACED, dv):
                text = dv
        return [{'Key': path, 'Name': '', 'Type': 'String', 'Data': text, 'Suffix': tail}]
    names = [n.lower() for n in entry['names']] if not opts.get('case_sensitive_names') else list(entry['names'])
    out = []
    for v in reg.values(path):
        vn = v['Name']
        probe = vn if opts.get('case_sensitive_names') else vn.lower()
        if mode in ('value', 'subkeys', 'subsubkeys', 'tree') and probe not in names:
            continue
        if entry.get('skipNameRe') and re.search(entry['skipNameRe'], vn) and not opts.get('no_skip_name'):
            continue
        suffix = tail
        if mode in ('values', 'subvalues') or len(entry['names']) > 1:
            suffix = (suffix + '\\' if suffix else '') + (vn or '(default)')
        data = v['Data']
        if datum == 'name':
            data = vn
        elif entry.get('packed'):
            data = packed_path(v['Type'], v['Data'])
        out.append({'Key': path, 'Name': vn, 'Type': v['Type'], 'Data': data, 'Suffix': suffix})
    return out


def watched_items(reg, sigs, errors, env=None, opts=None):
    opts = opts or {}
    out = []
    vf = opts.get('verdict', verdict)
    for e in ASEP:
        if e['mode'] == 'special':
            continue
        each = '' if opts.get('no_each') else e.get('each', '')
        for key in e['keys']:
            places, over = watched_places(e, key, reg, opts)
            seen = 0
            for place, tail in places:
                for c in watched_content(e, place, tail, reg, env, opts):
                    seen += 1
                    if seen > LIMIT:
                        over = True
                        break
                    if not each:
                        dll = str(reg.value(c['Key'], e['dllValue'], '', env) or '').strip() if e.get('dllValue') and not opts.get('no_dll_value') else ''
                        if dll:
                            it = watched_item(e, c['Key'], e['dllValue'], 'String', dll, c['Suffix'], reg, sigs, env, vf, opts, kind_over='dll')
                        else:
                            it = watched_item(e, c['Key'], c['Name'], c['Type'], c['Data'], c['Suffix'], reg, sigs, env, vf, opts)
                        if it is not None:
                            out.append(it)
                        continue
                    many = []
                    parts = split_list(c['Data'], each, many, opts.get('list_limit', 1000))
                    if many and not opts.get('list_limit'):
                        errors.setdefault(e['check'], []).append('%s [%s] lists more than 1,000 names; the rest was not read.' % (c['Key'], c['Name']))
                    for part in parts:
                        sfx = (c['Suffix'] + ': ' if c['Suffix'] else '') + part
                        it = watched_item(e, c['Key'], c['Name'], c['Type'], part, sfx, reg, sigs, env, vf, opts)
                        if it is not None:
                            out.append(it)
                if over:
                    break
            if over:
                msg = '%s holds more than %s entries; the rest was not read.' % (key, format(LIMIT, ','))
                for cid in ('PERS-ASEP', 'PERS-WINLOGON'):
                    errors.setdefault(cid, [])
                    if msg not in errors[cid]:
                        errors[cid].append(msg)
    return out


def network_provider_items(reg, sigs, env=None, opts=None):
    opts = opts or {}
    entry = ENTRY.get('netprovider')
    out, seen = [], set()
    if entry is None:
        return out
    for order in ('HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order', 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\HwOrder'):
        listing = str(reg.value(order, 'ProviderOrder', '', env))
        for name in split_list(listing, ',', None, opts.get('list_limit', 1000)):
            if len(name) > 256 or name.upper() in seen:
                continue
            seen.add(name.upper())
            key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\' + name + '\\NetworkProvider'
            st = reg.state(key, 'ProviderPath')
            if not st['Exists']:
                continue
            it = watched_item(entry, key, 'ProviderPath', st['Type'], st['Data'], name, reg, sigs, env, opts.get('verdict', verdict), opts)
            if it is not None:
                out.append(it)
    return out


def hidden_task_items(reg, sigs, task_files, errors, is_admin=True, env=None, opts=None):
    opts = opts or {}
    out = []
    if not reg.exists(TREE):
        if is_admin:
            errors.setdefault('PERS-TASKS', []).append('The task registrations in the registry could not be opened, so tasks hidden from Task Scheduler were not looked for.')
        return out
    stack = ['']
    while stack:
        rel = stack.pop()
        for sub in reg.subkeys(TREE + rel):
            child = rel + '\\' + sub
            stack.append(child)
            key = TREE + child
            has_id = reg.state(key, 'Id')['Exists'] or opts.get('folders_are_tasks', False)
            hidden = has_id and not reg.state(key, 'SD')['Exists']
            if not hidden:
                continue
            cmd = task_files.get(child, '')
            exe = resolve_bare_path(executable_path(expand_env(cmd, env), env)) if cmd else ''
            it = new_item('Task', child, exe, cmd, key)
            it['State'] = 'Hidden'
            measure(it, True, sigs, env)
            set_min_severity(it, 'High', 'no security descriptor')
            add_finding(it, 'PERS-TASKS')
            it['Detail'] = 'hidden task'
            it['NonDefault'] = True
            out.append(complete(it))
    return out


def run_world(w, opts=None):
    """Every item the three collectors produce for one case, and the inventory errors they record."""
    env = dict(ENV, **w.get('env', {})) if w.get('env') else None
    reg = Reg(expand_gen(w))
    sigs = {k.lower(): v for k, v in w.get('sigs', {}).items()}
    errors = {}
    items = watched_items(reg, sigs, errors, env, opts)
    items += network_provider_items(reg, sigs, env, opts)
    items += hidden_task_items(reg, sigs, w.get('tasks', {}), errors, w.get('admin', True), env, opts)
    return items, errors


def expand_gen(w):
    keys = list(w.get('reg', []))
    g = w.get('gen')
    if g:
        keys.append({'key': g['key'], 'values': [['v%04d' % i, 'String', g['data']] for i in range(g['count'])]})
    return keys


# ------------------------------------------------------------------ the corpus
WIN = ['Windows', 'Microsoft Windows', 'Microsoft Corporation']
MS = ['Microsoft', 'Microsoft Corporation', 'Microsoft Corporation']
UNSIGNED = ['Unsigned', '', '']


def tp(name):
    return ['ThirdParty', name, name]


def K(key, *values):
    return {'key': key, 'values': [list(v) for v in values]}


def S(name, data, typ='String'):
    return (name, typ, data)


HKCU_ENV = 'HKCU\\Environment'
HKLM_ENV = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment'
CV = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion'
NTCV = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
AS = 'HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components'
AS32 = 'HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Active Setup\\Installed Components'
B64 = 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA'
USF = 'HKCU\\' + CV + '\\Explorer\\User Shell Folders'
SF = 'HKCU\\' + CV + '\\Explorer\\Shell Folders'
USF_M = 'HKLM\\' + CV + '\\Explorer\\User Shell Folders'
SF_M = 'HKLM\\' + CV + '\\Explorer\\Shell Folders'
STARTUP_TAIL = '\\Microsoft\\Windows\\Start Menu\\Programs\\Startup'
DESK = 'HKCU\\Control Panel\\Desktop'
OT = 'HKCU\\Software\\Microsoft\\Office test\\Special\\Perf'
CMDP = 'Software\\Microsoft\\Command Processor'
SDB = 'HKLM\\' + NTCV + '\\AppCompatFlags\\InstalledSDB'
NP_ORDER = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order'
NP_HW = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\HwOrder'
SVC = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\'
GUID1 = '{09108e71-974c-4010-89cb-acf471ae9e2c}'
GUID2 = '{11111111-2222-3333-4444-555555555555}'
STOCK_NP = [
    K(NP_ORDER, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient')),
    K(NP_HW, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient')),
    K(SVC + 'RDPNP\\NetworkProvider', S('Name', 'Microsoft Terminal Services'), S('ProviderPath', '%SystemRoot%\\System32\\drprov.dll', 'ExpandString')),
    K(SVC + 'LanmanWorkstation\\NetworkProvider', S('Name', 'Microsoft Windows Network'), S('ProviderPath', '%SystemRoot%\\System32\\ntlanman.dll', 'ExpandString')),
    K(SVC + 'webclient\\NetworkProvider', S('Name', 'Web Client Network'), S('ProviderPath', '%SystemRoot%\\System32\\davclnt.dll', 'ExpandString')),
]
STOCK_NP_SIGS = {'drprov.dll': WIN, 'ntlanman.dll': WIN, 'davclnt.dll': WIN}
STOCK_NP_QUIET = ['Network provider: RDPNP', 'Network provider: LanmanWorkstation', 'Network provider: webclient']
STOCK_TREE = [
    K(TREE, S('SD', 'AQAEgA==', 'Binary')),
    K(TREE + '\\Microsoft', S('SD', 'AQAEgA==', 'Binary')),
    K(TREE + '\\Microsoft\\Windows', S('SD', 'AQAEgA==', 'Binary')),
    K(TREE + '\\Microsoft\\Windows\\Defrag', S('SD', 'AQAEgA==', 'Binary')),
    K(TREE + '\\Microsoft\\Windows\\Defrag\\ScheduledDefrag', S('Id', '{2E1D1D5A-0001-4000-8000-000000000001}'), S('Index', 3, 'DWord'), S('SD', 'AQAEgA==', 'Binary')),
    K(TREE + '\\GoogleUpdateTaskMachineCore', S('Id', '{2E1D1D5A-0002-4000-8000-000000000002}'), S('Index', 2, 'DWord'), S('SD', 'AQAEgA==', 'Binary')),
]

WORLDS = []


def world(label, cls, reg, flag=None, quiet=None, src='', **more):
    w = {'label': label, 'cls': cls, 'src': src, 'reg': reg, 'flag': flag or {}, 'quiet': quiet or []}
    w.update(more)
    WORLDS.append(w)


# --- logon script (ATT&CK T1037.001: APT28 loader, Cobalt Group; the file names are of the shape reported, INFERENCE)
world('logon script: batch file in the user profile', 'positive',
      [K(HKCU_ENV, S('Path', '%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;', 'ExpandString'), S('TEMP', '%USERPROFILE%\\AppData\\Local\\Temp', 'ExpandString'),
         S('UserInitMprLogonScript', 'C:\\Users\\alice\\AppData\\Local\\cdnver.bat'))],
      flag={'Logon script': 'High'}, src='T1037.001')
world('logon script: encoded PowerShell', 'positive',
      [K(HKCU_ENV, S('UserInitMprLogonScript', 'powershell.exe -nop -w hidden -enc ' + B64))], flag={'Logon script': 'High'}, src='T1037.001')
world('user environment with ordinary values only', 'negative',
      [K(HKCU_ENV, S('Path', '%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;', 'ExpandString'), S('TEMP', '%USERPROFILE%\\AppData\\Local\\Temp', 'ExpandString'),
         S('TMP', '%USERPROFILE%\\AppData\\Local\\Temp', 'ExpandString'), S('OneDrive', 'C:\\Users\\alice\\OneDrive'))])
world('logon script value present but empty', 'negative', [K(HKCU_ENV, S('UserInitMprLogonScript', '   '))])
world('logon script: value name in lower case', 'variation', [K(HKCU_ENV, S('userinitmprlogonscript', 'C:\\Users\\alice\\AppData\\Local\\cdnver.bat'))],
      flag={'Logon script': 'High'}, of='logon script: batch file in the user profile')
world('logon script: path through a variable', 'variation', [K(HKCU_ENV, S('UserInitMprLogonScript', '%PUBLIC%\\Libraries\\cdnver.bat', 'ExpandString'))],
      flag={'Logon script': 'High'}, of='logon script: batch file in the user profile')
world('logon script: quoted path with a space and an argument', 'variation', [K(HKCU_ENV, S('UserInitMprLogonScript', '"C:\\Users\\alice\\AppData\\Local\\cdn ver.bat" /q'))],
      flag={'Logon script': 'High'}, of='logon script: batch file in the user profile')
world('logon script: stored as a list of strings', 'variation', [K(HKCU_ENV, S('UserInitMprLogonScript', ['C:\\Users\\Public\\a.bat'], 'MultiString'))],
      flag={'Logon script': 'High'}, of='logon script: batch file in the user profile')
world('logon script: a path with characters no file name can have', 'variation', [K(HKCU_ENV, S('UserInitMprLogonScript', 'C:\\Users\\Public\\a|b<c>.exe'))],
      flag={'Logon script': 'High'}, of='logon script: batch file in the user profile',
      src='R-77: on Windows PowerShell this content stopped the collector before 1.5.0')

# --- Active Setup (ATT&CK T1547.014: PoisonIvy, Tropic Trooper). Stock entries as remembered from Windows 10 and 11: INFERENCE.
STOCK_AS = [
    K(AS + '\\{2C7339CF-2B09-4501-B3F3-F3508C9228ED}', S('', 'Themes Setup'), S('StubPath', '%SystemRoot%\\system32\\regsvr32.exe /s /n /i:/UserInstall %SystemRoot%\\system32\\themeui.dll', 'ExpandString')),
    K(AS + '\\{6BF52A52-394A-11d3-B153-00C04F79FAA6}', S('StubPath', '%SystemRoot%\\system32\\unregmp2.exe /FirstLogon', 'ExpandString')),
    K(AS + '\\{89820200-ECBD-11cf-8B85-00AA005B4383}', S('StubPath', 'C:\\Windows\\System32\\ie4uinit.exe -UserConfig')),
    K(AS + '\\{89B4C1CD-B018-4511-B0A1-5476DBF70820}', S('StubPath', 'C:\\Windows\\System32\\Rundll32.exe C:\\Windows\\System32\\mscories.dll,Install')),
    K(AS + '\\{9459C573-B17A-45AE-9F64-1857B5D58CEE}', S('StubPath', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\131.0.2903.86\\Installer\\setup.exe" --configure-user-settings --verbose-logging --system-level --msedge --channel=stable')),
    K(AS + '\\{8A69D345-D564-463c-AFF1-A69D9E530F96}', S('StubPath', '"C:\\Program Files\\Google\\Chrome\\Application\\131.0.6778.86\\Installer\\chrmstp.exe" --configure-user-settings --verbose-logging --system-level')),
    K(AS + '\\{44BBA840-CC51-11CF-AAFA-00AA00B6015C}', S('StubPath', '"%ProgramFiles%\\Windows Mail\\WinMail.exe" OCInstallUserConfigOE', 'ExpandString')),
    K(AS + '\\{D27CDB6E-AE6D-11cf-96B8-444553540000}', S('IsInstalled', 1, 'DWord'), S('Version', '32,0,0,465')),
    K(AS + '\\DirectDrawEx', S('', 'DirectDrawEx')),
    K(AS32 + '\\{6BF52A52-394A-11d3-B153-00C04F79FAA6}', S('StubPath', '%SystemRoot%\\system32\\unregmp2.exe /FirstLogon', 'ExpandString')),
]
STOCK_AS_SIGS = {'regsvr32.exe': WIN, 'themeui.dll': WIN, 'unregmp2.exe': WIN, 'ie4uinit.exe': WIN, 'rundll32.exe': WIN, 'mscories.dll': WIN,
                 'setup.exe': MS, 'chrmstp.exe': tp('Google LLC')}
world('Active Setup: the entries of a stock Windows with Edge and Chrome', 'negative', STOCK_AS, sigs=STOCK_AS_SIGS,
      quiet=['Active Setup: {2C7339CF-2B09-4501-B3F3-F3508C9228ED}', 'Active Setup: {6BF52A52-394A-11d3-B153-00C04F79FAA6}', 'Active Setup: {89820200-ECBD-11cf-8B85-00AA005B4383}',
             'Active Setup: {89B4C1CD-B018-4511-B0A1-5476DBF70820}', 'Active Setup: {9459C573-B17A-45AE-9F64-1857B5D58CEE}', 'Active Setup: {8A69D345-D564-463c-AFF1-A69D9E530F96}',
             'Active Setup: {44BBA840-CC51-11CF-AAFA-00AA00B6015C}', 'Active Setup: {6BF52A52-394A-11d3-B153-00C04F79FAA6}'])
# Read on Windows 10 22H2 (build 19045): two entries hold a command that names no program, so no signature vouches
# for them. The text is accepted in its own subkey only.
world('Active Setup: the two entries of Windows 10 22H2 that name no program', 'negative',
      [K(AS + '\\{2C7339CF-2B09-4501-B3F3-F3508C9228ED}', S('', 'Themes Setup'), S('StubPath', '/UserInstall'), S('IsInstalled', 1, 'DWord')),
       K(AS + '\\{89820200-ECBD-11cf-8B85-00AA005B4340}', S('', 'Windows Desktop Update'), S('StubPath', 'U'), S('IsInstalled', 1, 'DWord'))],
      src='Windows 10 22H2 (19045), read on a stock install')
world('Active Setup: the stub of Windows Desktop Update under a made-up component id', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'U'))],
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'Medium'}, src='T1547.014: Windows stores "U" in one component only')
world('Active Setup: unsigned program under a made-up component id', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\Windows\\System32\\svchosts.exe'))], sigs={'svchosts.exe': UNSIGNED},
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'Medium'}, src='T1547.014')
world('Active Setup: program in a folder users can write to', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\Users\\Public\\Libraries\\update.exe'))], sigs={'update.exe': UNSIGNED},
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'High'}, src='T1547.014')
world('Active Setup: a Windows program that starts encoded PowerShell', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\Windows\\System32\\cmd.exe /c powershell -w hidden -enc ' + B64))], sigs={'cmd.exe': WIN},
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'High'}, src='T1547.014 with T1059.001')
world('Active Setup: program missing from a folder users can write to', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\ProgramData\\Updater\\upd.exe'))],
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'High'}, src='T1547.014: anyone can put the program there')
world('Active Setup: rundll32 loading a DLL from a user profile', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'rundll32.exe C:\\Users\\alice\\AppData\\Roaming\\x\\y.dll,Start'))], sigs={'rundll32.exe': WIN, 'y.dll': UNSIGNED},
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'High'}, src='T1547.014 with T1218.011')
world('Active Setup: the same under the 32-bit key', 'variation',
      [K(AS32 + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\Users\\Public\\Libraries\\update.exe'))], sigs={'update.exe': UNSIGNED},
      flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'High'}, of='Active Setup: program in a folder users can write to')
world('Active Setup: stock entry in other case and quoted', 'variation',
      [K(AS + '\\{6BF52A52-394A-11d3-B153-00C04F79FAA6}', S('stubpath', '"C:\\WINDOWS\\SYSTEM32\\UNREGMP2.EXE" /FirstLogon'))], sigs={'unregmp2.exe': WIN},
      quiet=['Active Setup: {6BF52A52-394A-11d3-B153-00C04F79FAA6}'], of='Active Setup: the entries of a stock Windows with Edge and Chrome')
world('Active Setup: quoted rundll32 with a quoted Windows DLL', 'negative',
      [K(AS + '\\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', S('StubPath', '"C:\\Windows\\System32\\rundll32.exe" "C:\\Windows\\System32\\iesetup.dll",IEHardenAdmin'))],
      sigs={'rundll32.exe': WIN, 'iesetup.dll': WIN}, quiet=['Active Setup: {A509B1A7-37EF-4b3f-8CFC-4F3A74704073}'])
world('Active Setup: a script host with an unsigned script in Program Files', 'positive',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', 'C:\\Windows\\System32\\wscript.exe "C:\\Program Files\\Common Files\\Sys\\run.vbs"'))],
      sigs={'wscript.exe': WIN, 'run.vbs': UNSIGNED}, flag={'Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}': 'Medium'}, src='T1547.014 with T1059.005')
world('Active Setup: rundll32 with a DLL signed by its vendor', 'negative',
      [K(AS + '\\{B2C3D4E5-0000-4000-8000-00000000F00D}', S('StubPath', '"C:\\Windows\\System32\\rundll32.exe" "C:\\Program Files\\Vendor\\v.dll",Setup'))],
      sigs={'rundll32.exe': WIN, 'v.dll': tp('Vendor Inc')}, quiet=['Active Setup: {B2C3D4E5-0000-4000-8000-00000000F00D}'])
world('Active Setup: signed program under a look-alike of a user folder', 'gap',
      [K(AS + '\\{A1B2C3D4-0000-4000-8000-00000000BEEF}', S('StubPath', '"C:\\Program Files\\Common Files\\Helper\\helper.exe" /silent'))], sigs={'helper.exe': tp('Any Publisher Ltd')},
      quiet=['Active Setup: {A1B2C3D4-0000-4000-8000-00000000BEEF}'],
      src='a program with any valid code-signing certificate in Program Files is taken for installed software')

# --- RunOnceEx, RunServices, legacy start values (ATT&CK T1547.001; the Depend example is the one the technique page gives)
world('RunOnceEx: a command', 'positive', [K('HKLM\\' + CV + '\\RunOnceEx', S('Title', 'Setup'), S('Flags', 0, 'DWord')), K('HKLM\\' + CV + '\\RunOnceEx\\0001', S('1', '||C:\\Users\\Public\\run.exe'))],
      flag={'RunOnceEx: 0001\\1': 'Medium'}, pathClass={'RunOnceEx: 0001\\1': 'UserPublic'}, src='T1547.001')
world('RunOnceEx: a DLL under Depend', 'positive', [K('HKLM\\' + CV + '\\RunOnceEx\\0001\\Depend', S('1', 'C:\\temp\\evil.dll'))],
      flag={'RunOnceEx: 0001\\Depend\\1': 'Medium'}, src='T1547.001')
world('RunOnceEx: only the title and flags of the key itself', 'negative', [K('HKLM\\' + CV + '\\RunOnceEx', S('Title', 'Setup'), S('Flags', 0, 'DWord'))])
world('RunOnceEx: per user, DLL and function form', 'variation', [K('HKCU\\' + CV + '\\RunOnceEx\\Setup', S('', 'C:\\Users\\alice\\AppData\\Local\\Temp\\x.dll|DllRegisterServer|'))],
      flag={'RunOnceEx: Setup\\(default)': 'Medium'}, pathClass={'RunOnceEx: Setup\\(default)': 'UserTemp'}, of='RunOnceEx: a command')
world('RunServices: a value', 'positive', [K('HKLM\\' + CV + '\\RunServices', S('svc', 'C:\\Windows\\Temp\\svc.exe'))], flag={'RunServices: svc': 'Medium'}, src='T1547.001')
world('RunServicesOnce: a value for the user', 'positive', [K('HKCU\\' + CV + '\\RunServicesOnce', S('once', 'C:\\Users\\Public\\o.exe'))], flag={'RunServices: once': 'Medium'}, src='T1547.001')
world('RunServices: the keys exist and are empty', 'negative', [K('HKLM\\' + CV + '\\RunServices'), K('HKCU\\' + CV + '\\RunServicesOnce')])
world('legacy start value: load', 'positive', [K('HKCU\\' + NTCV + '\\Windows', S('Device', 'Microsoft Print to PDF,winspool,Ne01:'), S('Load', 'C:\\Users\\alice\\AppData\\Roaming\\svhost.exe'))],
      flag={'Legacy start value: Load': 'High'}, src='T1547.001')
world('legacy start value: run, name in lower case', 'positive', [K('HKCU\\' + NTCV + '\\Windows', S('run', 'C:\\Users\\Public\\a.exe'))],
      flag={'Legacy start value: run': 'High'}, src='T1547.001 (the run value: INFERENCE, same key and mechanism)')
world('legacy start values: the stock key', 'negative', [K('HKCU\\' + NTCV + '\\Windows', S('Device', 'Microsoft Print to PDF,winspool,Ne01:'), S('LegacyDefaultPrinterMode', 0, 'DWord'), S('Load', ''))])

# --- Startup folder location (ATT&CK T1547.001 lists both keys)
STOCK_SF = [
    K(USF, S('Startup', '%USERPROFILE%\\AppData\\Roaming' + STARTUP_TAIL, 'ExpandString'), S('Desktop', '%USERPROFILE%\\Desktop', 'ExpandString')),
    K(SF, S('Startup', 'C:\\Users\\alice\\AppData\\Roaming' + STARTUP_TAIL), S('Desktop', 'C:\\Users\\alice\\Desktop')),
    K(USF_M, S('Common Startup', '%ProgramData%' + STARTUP_TAIL, 'ExpandString')),
    K(SF_M, S('Common Startup', 'C:\\ProgramData' + STARTUP_TAIL)),
]
world('Startup folders: the stock values', 'negative', STOCK_SF)
world('Startup folder of the user moved to a public folder', 'positive', [K(USF, S('Startup', 'C:\\Users\\Public\\Startup', 'ExpandString'))],
      flag={'Startup folder location': 'Medium'}, src='T1547.001')
world('Startup folder for all users moved', 'positive', [K(USF_M, S('Common Startup', 'C:\\ProgramData\\Hidden\\Startup', 'ExpandString'))],
      flag={'Startup folder location (all users)': 'High'}, src='T1547.001')
world('Startup folder: only the legacy value differs', 'positive', [K(SF, S('Startup', 'D:\\x\\Startup'))], flag={'Startup folder location (legacy value)': 'Medium'}, src='T1547.001')
world('Startup folder for all users: only the legacy value differs', 'positive', [K(SF_M, S('Common Startup', '\\\\server\\share\\Startup'))],
      flag={'Startup folder location (all users, legacy value)': 'High'}, src='T1547.001')
world('Startup folder: the default written in upper case with a trailing backslash', 'variation', [K(SF, S('Startup', 'C:\\USERS\\ALICE\\APPDATA\\ROAMING' + STARTUP_TAIL.upper() + '\\'))],
      of='Startup folders: the stock values')
world('Startup folder: the default through APPDATA and ALLUSERSPROFILE', 'variation',
      [K(USF, S('Startup', '%APPDATA%' + STARTUP_TAIL, 'ExpandString')), K(USF_M, S('Common Startup', '%ALLUSERSPROFILE%' + STARTUP_TAIL, 'ExpandString'))],
      of='Startup folders: the stock values')
world('Startup folder: the stock value on a PC whose profiles are not under Users', 'negative', [K(USF, S('Startup', '%USERPROFILE%\\AppData\\Roaming' + STARTUP_TAIL, 'ExpandString'))],
      env={'USERPROFILE': 'E:\\Profiles\\alice', 'APPDATA': 'E:\\Profiles\\alice\\AppData\\Roaming'}, pyOnly=True)
world('Startup folder: the default shape reached by climbing out of Users', 'variation',
      [K(USF, S('Startup', 'C:\\Users\\..\\Drop\\AppData\\Roaming' + STARTUP_TAIL, 'ExpandString'))],
      flag={'Startup folder location': 'Medium'}, of='Startup folder of the user moved to a public folder')
world('Startup folder: the same path shape under another profile', 'gap', [K(USF, S('Startup', 'C:\\Users\\Public\\AppData\\Roaming' + STARTUP_TAIL, 'ExpandString'))],
      src='a folder of the same shape under another profile reads as the default; the files in it are still listed and scored as startup items')

# --- screen saver (ATT&CK T1546.002: Gazer)
world('screen saver: one that ships with Windows', 'negative', [K(DESK, S('ScreenSaveActive', '1'), S('SCRNSAVE.EXE', 'C:\\Windows\\system32\\Mystify.scr'))], sigs={'mystify.scr': WIN},
      quiet=['Screen saver'])
world('screen saver: none set', 'negative', [K(DESK, S('ScreenSaveActive', '0'), S('ScreenSaveTimeOut', '900'))])
world('screen saver: a program in the user profile', 'positive', [K(DESK, S('SCRNSAVE.EXE', 'C:\\Users\\alice\\AppData\\Roaming\\Adobe\\adobeupd.scr'))], sigs={'adobeupd.scr': UNSIGNED},
      flag={'Screen saver': 'High'}, src='T1546.002')
world('screen saver: unsigned file in System32', 'positive', [K(DESK, S('SCRNSAVE.EXE', 'C:\\Windows\\System32\\fliqlo.scr'))], sigs={'fliqlo.scr': UNSIGNED},
      flag={'Screen saver': 'Medium'}, src='T1546.002 (a hobby screen saver looks the same: Medium, not High)')
world('screen saver: signed by another publisher', 'positive', [K(DESK, S('SCRNSAVE.EXE', 'C:\\Program Files\\Saver\\saver.scr'))], sigs={'saver.scr': tp('Saver Software GmbH')},
      flag={'Screen saver': 'Medium'}, src='T1546.002')
world('screen saver: short path through a variable', 'variation', [K(DESK, S('SCRNSAVE.EXE', '%PUBLIC%\\MUSIC~1\\x.scr', 'ExpandString'))],
      flag={'Screen saver': 'High'}, of='screen saver: a program in the user profile')
world('screen saver: set through the policy key', 'variation', [K('HKCU\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop', S('SCRNSAVE.EXE', 'C:\\Users\\Public\\x.scr'))],
      flag={'Screen saver': 'High'}, of='screen saver: a program in the user profile')
world('screen saver: a Windows program that loads a DLL from a public folder', 'variation',
      [K(DESK, S('SCRNSAVE.EXE', 'C:\\Windows\\System32\\rundll32.exe C:\\Users\\Public\\x.dll,Run'))], sigs={'rundll32.exe': WIN, 'x.dll': UNSIGNED},
      flag={'Screen saver': 'High'}, of='screen saver: a program in the user profile')
world('screen saver: file no longer in System32', 'negative', [K(DESK, S('SCRNSAVE.EXE', 'C:\\Windows\\System32\\old3d.scr'))], quiet=['Screen saver'])

# --- Office test (ATT&CK T1137.002; Unit 42: the key does not exist on a clean system with Office, and the Sofacy loader was btecache.dll)
world('Office test: a loader DLL as the default value', 'positive', [K(OT, S('', 'C:\\Users\\alice\\AppData\\Roaming\\btecache.dll'))], sigs={'btecache.dll': UNSIGNED},
      flag={'Office test DLL': 'High'}, src='T1137.002, Unit 42 (the folder of the DLL: INFERENCE)')
world('Office test: for the computer, 64-bit and 32-bit keys', 'positive',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office test\\Special\\Perf', S('', 'C:\\ProgramData\\o.dll')), K('HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Office test\\Special\\Perf', S('', 'C:\\ProgramData\\o.dll'))],
      flag={'Office test DLL': 'High'}, count=2, src='T1137.002')
world('Office test: the key exists without a value', 'negative', [K(OT)])
world('Office test: a bare DLL name', 'variation', [K(OT, S('', 'btecache.dll'))], flag={'Office test DLL': 'High'}, of='Office test: a loader DLL as the default value')

# --- .NET profiler (ATT&CK T1574.012: Blue Mockingbird set machine variables with wmic; Atomic Red Team T1574.012 tests 1 and 2)
world('.NET profiler: machine scope, unsigned DLL', 'positive',
      [K(HKLM_ENV, S('COR_ENABLE_PROFILING', '1'), S('COR_PROFILER', GUID1), S('COR_PROFILER_PATH', 'C:\\ProgramData\\Microsoft\\DRM\\wmfp.dll'), S('ComSpec', '%SystemRoot%\\system32\\cmd.exe', 'ExpandString'))],
      sigs={'wmfp.dll': UNSIGNED}, flag={'.NET profiler: COR_PROFILER_PATH': 'High'}, quiet=['.NET profiler class: COR_PROFILER'], src='T1574.012, Red Canary; Atomic T1574.012 #2')
world('.NET profiler: user scope with the class registered for the user', 'positive',
      [K(HKCU_ENV, S('COR_ENABLE_PROFILING', '1'), S('COR_PROFILER', GUID1), S('COR_PROFILER_PATH', 'C:\\AtomicRedTeam\\atomics\\T1574.012\\bin\\T1574.012x64.dll')),
       K('HKCU\\Software\\Classes\\CLSID\\' + GUID1 + '\\InprocServer32', S('', 'C:\\AtomicRedTeam\\atomics\\T1574.012\\bin\\T1574.012x64.dll'))],
      sigs={'t1574.012x64.dll': UNSIGNED}, flag={'.NET profiler: COR_PROFILER_PATH': 'High', '.NET profiler class: COR_PROFILER': 'High'}, src='Atomic T1574.012 #1')
world('.NET profiler: class registered for the user, no path variable', 'positive',
      [K(HKCU_ENV, S('COR_ENABLE_PROFILING', '1'), S('COR_PROFILER', GUID2)), K('HKCU\\Software\\Classes\\CLSID\\' + GUID2 + '\\InprocServer32', S('', 'C:\\Users\\alice\\AppData\\Local\\prof.dll'))],
      sigs={'prof.dll': UNSIGNED}, flag={'.NET profiler class: COR_PROFILER': 'High'}, src='T1574.012')
world('.NET profiler: named by ProgID', 'variation',
      [K(HKCU_ENV, S('COR_PROFILER', 'My.Profiler')), K('HKCU\\Software\\Classes\\My.Profiler\\CLSID', S('', GUID2)),
       K('HKCU\\Software\\Classes\\CLSID\\' + GUID2 + '\\InprocServer32', S('', 'C:\\Users\\alice\\AppData\\Local\\prof.dll'))],
      sigs={'prof.dll': UNSIGNED}, flag={'.NET profiler class: COR_PROFILER': 'High'}, of='.NET profiler: class registered for the user, no path variable')
world('.NET profiler: class id set alone and not registered', 'negative', [K(HKCU_ENV, S('COR_PROFILER', GUID2))], quiet=['.NET profiler class: COR_PROFILER'])
world('.NET profiler: the newer variable names, one in lower case', 'variation',
      [K(HKLM_ENV, S('DOTNET_PROFILER_PATH_ARM64', 'C:\\ProgramData\\p\\a.dll'), S('coreclr_profiler_path_64', 'C:\\ProgramData\\p\\b.dll'))], sigs={'a.dll': UNSIGNED, 'b.dll': UNSIGNED},
      flag={'.NET profiler: DOTNET_PROFILER_PATH_ARM64': 'High', '.NET profiler: coreclr_profiler_path_64': 'High'}, of='.NET profiler: machine scope, unsigned DLL')
world('.NET profiler: unsigned DLL in Program Files, quoted', 'positive', [K(HKLM_ENV, S('COR_PROFILER_PATH', '"C:\\Program Files\\Tool\\p.dll"'))], sigs={'p.dll': UNSIGNED},
      flag={'.NET profiler: COR_PROFILER_PATH': 'High'}, src='T1574.012')
world('.NET profiler: a signed monitoring agent', 'review',
      [K(HKLM_ENV, S('COR_ENABLE_PROFILING', '1'), S('COR_PROFILER', '{846F5F1C-F9AE-4B07-969E-05C26BC060D8}'),
         S('COR_PROFILER_PATH_64', 'C:\\Program Files\\Datadog\\.NET Tracer\\win-x64\\Datadog.Trace.ClrProfiler.Native.dll'),
         S('CORECLR_PROFILER_PATH_64', 'C:\\Program Files\\Datadog\\.NET Tracer\\win-x64\\Datadog.Trace.ClrProfiler.Native.dll'))],
      sigs={'datadog.trace.clrprofiler.native.dll': tp('Datadog, Inc')},
      flag={'.NET profiler: COR_PROFILER_PATH_64': 'Low', '.NET profiler: CORECLR_PROFILER_PATH_64': 'Low'}, quiet=['.NET profiler class: COR_PROFILER'])
world('.NET profiler: environment without profiler values', 'negative',
      [K(HKLM_ENV, S('ComSpec', '%SystemRoot%\\system32\\cmd.exe', 'ExpandString'), S('NUMBER_OF_PROCESSORS', '8'), S('DOTNET_CLI_TELEMETRY_OPTOUT', '1'))])

# --- application domain manager (ATT&CK T1574.014; the variable is documented for the AppDomainManager class; no report of this route read: INFERENCE)
world('application domain manager named for every .NET Framework process', 'positive',
      [K(HKLM_ENV, S('APPDOMAIN_MANAGER_ASM', 'Injector, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null'), S('APPDOMAIN_MANAGER_TYPE', 'Injector.Manager'))],
      flag={'.NET application domain manager': 'High'}, src='T1574.014')
world('application domain manager: only the type variable', 'negative', [K(HKCU_ENV, S('APPDOMAIN_MANAGER_TYPE', 'Injector.Manager'))])

# --- per-user command for program types (ATT&CK T1546.001: Kimsuky, SILENTTRINITY)
world('per-user command for .exe programs', 'positive', [K('HKCU\\Software\\Classes\\exefile\\shell\\open\\command', S('', '"C:\\Users\\alice\\AppData\\Roaming\\svc.exe" "%1" %*'))],
      sigs={'svc.exe': UNSIGNED}, flag={'Per-user command for .exe programs': 'High'}, src='T1546.001')
world('per-user command equal to the one of Windows', 'negative', [K('HKCU\\Software\\Classes\\exefile\\shell\\open\\command', S('', '"%1" %*'))])
world('per-user command for .bat scripts through cmd', 'variation', [K('HKCU\\Software\\Classes\\batfile\\shell\\open\\command', S('', 'cmd.exe /c C:\\Users\\Public\\l.bat & "%1" %*'))],
      sigs={'cmd.exe': WIN}, flag={'Per-user command for .bat scripts': 'High'}, of='per-user command for .exe programs')
world('per-user classes that are not program types', 'negative',
      [K('HKCU\\Software\\Classes\\txtfile\\shell\\open\\command', S('', '"C:\\Program Files\\Notepad++\\notepad++.exe" "%1"')), K('HKCU\\Software\\Classes\\.txt', S('', 'txtfile'))])
for handler, what in (('cmdfile', '.cmd scripts'), ('comfile', '.com programs'), ('scrfile', '.scr screen savers'), ('piffile', '.pif shortcuts')):
    world('per-user command for ' + what, 'variation', [K('HKCU\\Software\\Classes\\' + handler + '\\shell\\open\\command', S('', '"C:\\Users\\Public\\h.exe" "%1" %*'))],
          flag={'Per-user command for ' + what: 'High'}, of='per-user command for .exe programs')

# --- Winlogon (ATT&CK T1547.004; Microsoft: notification packages are ignored since Windows Vista)
world('Winlogon notification package: unsigned DLL', 'positive', [K('HKLM\\' + NTCV + '\\Winlogon\\Notify\\evilnotify', S('DllName', 'C:\\Windows\\System32\\evilnotify.dll'), S('Logon', 'OnLogon'))],
      sigs={'evilnotify.dll': UNSIGNED}, flag={'Winlogon notification package: evilnotify': 'Medium'}, check='PERS-WINLOGON', src='T1547.004')
world('Winlogon notification package: a Windows DLL left from an older Windows', 'negative',
      [K('HKLM\\' + NTCV + '\\Winlogon\\Notify\\sclgntfy', S('DllName', 'C:\\Windows\\System32\\sclgntfy.dll'))], sigs={'sclgntfy.dll': WIN},
      quiet=['Winlogon notification package: sclgntfy'])
world('Winlogon: the stock key without Notify', 'negative', [K('HKLM\\' + NTCV + '\\Winlogon', S('Shell', 'explorer.exe'), S('Userinit', 'C:\\Windows\\system32\\userinit.exe,'))])
world('Winlogon Userinit for one user', 'positive', [K('HKCU\\' + NTCV + '\\Winlogon', S('Userinit', 'C:\\Users\\alice\\AppData\\Local\\u.exe'))],
      flag={'Per-user Winlogon Userinit': 'High'}, check='PERS-WINLOGON', src='T1547.004')

# --- Command Processor AutoRun (an Autoruns location; no incident report read: INFERENCE)
world('cmd AutoRun: a script in a public folder', 'positive', [K('HKCU\\' + CMDP, S('AutoRun', 'C:\\Users\\Public\\a.cmd'))], flag={'Command Processor AutoRun': 'Medium'}, src='INFERENCE')
world('cmd AutoRun: a shell add-on', 'review', [K('HKLM\\SOFTWARE\\Microsoft\\Command Processor', S('AutoRun', '"C:\\Program Files (x86)\\clink\\clink.bat" inject --autorun'))],
      flag={'Command Processor AutoRun': 'Medium'})
world('cmd: the stock key', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\Command Processor', S('CompletionChar', 9, 'DWord'), S('DefaultColor', 0, 'DWord'), S('EnableExtensions', 1, 'DWord'))])

# --- shim databases (ATT&CK T1546.011: FIN7, Pillowmint; Mandiant: the FIN7 database was described as "Microsoft KB2832077")
world('shim database: registered like the FIN7 one', 'positive',
      [K(SDB + '\\{11111111-AAAA-4BBB-8CCC-222222222222}', S('DatabasePath', 'C:\\Windows\\AppPatch\\Custom\\Custom64\\{11111111-AAAA-4BBB-8CCC-222222222222}.sdb'),
         S('DatabaseDescription', 'Microsoft KB2832077'), S('DatabaseType', 65536, 'DWord'))],
      flag={'Application compatibility database: {11111111-AAAA-4BBB-8CCC-222222222222}': 'Low'}, src='T1546.011, Mandiant')
world('shim database: the registration Windows makes itself', 'negative',
      [K(SDB + '\\{22221111-1111-1111-1111-111111111111}', S('DatabasePath', 'C:\\Windows\\AppPatch\\Custom\\Custom64\\{22221111-1111-1111-1111-111111111111}.sdb'))],
      src='the id that the Elastic rule for custom shim databases excludes as a Microsoft test registration')
world('shim database: no database installed', 'negative', [K(SDB)])
world('shim database: registered under the id Windows uses for its own', 'gap',
      [K(SDB + '\\{22221111-1111-1111-1111-111111111111}', S('DatabasePath', 'C:\\Windows\\AppPatch\\Custom\\Custom64\\{22221111-1111-1111-1111-111111111111}.sdb'),
         S('DatabaseDescription', 'Microsoft KB2832077'))],
      src='the same id is skipped whoever registered it')

# --- network providers (ATT&CK T1556.008 and S1131: NPPSPY under the label "logincontroll"; Microsoft: the default order is RDPNP,LanmanWorkstation,webclient)
world('network providers: the three of a stock Windows', 'negative', STOCK_NP, sigs=STOCK_NP_SIGS, quiet=STOCK_NP_QUIET)
world('network provider: NPPSpy under a look-alike name', 'positive',
      [K(NP_ORDER, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient,logincontroll'))] + STOCK_NP[1:] +
      [K(SVC + 'logincontroll\\NetworkProvider', S('Class', 2, 'DWord'), S('Name', 'logincontroll'), S('ProviderPath', '%SystemRoot%\\System32\\NPPSpy.dll', 'ExpandString'))],
      sigs=dict(STOCK_NP_SIGS, **{'nppspy.dll': UNSIGNED}), flag={'Network provider: logincontroll': 'High'}, quiet=STOCK_NP_QUIET, src='T1556.008, S1131')
world('network provider: NPPSpy behind 70 names without a registration (1.33.0)', 'variation',
      [K(NP_ORDER, S('ProviderOrder', ','.join(['RDPNP', 'LanmanWorkstation', 'webclient'] + ['pad%d' % i for i in range(70)] + ['logincontroll'])))] + STOCK_NP[1:] +
      [K(SVC + 'logincontroll\\NetworkProvider', S('ProviderPath', '%SystemRoot%\\System32\\NPPSpy.dll', 'ExpandString'))],
      sigs=dict(STOCK_NP_SIGS, **{'nppspy.dll': UNSIGNED}), flag={'Network provider: logincontroll': 'High'}, quiet=STOCK_NP_QUIET, of='network provider: NPPSpy under a look-alike name')
world('network provider: signed, of virtual machine software', 'review',
      [K(NP_ORDER, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient,VBoxSF'))] + STOCK_NP[1:] +
      [K(SVC + 'VBoxSF\\NetworkProvider', S('Name', 'VirtualBox Shared Folders'), S('ProviderPath', '%SystemRoot%\\System32\\VBoxMRXNP.dll', 'ExpandString'))],
      sigs=dict(STOCK_NP_SIGS, **{'vboxmrxnp.dll': tp('Oracle Corporation')}), flag={'Network provider: VBoxSF': 'Low'}, quiet=STOCK_NP_QUIET)
world('network provider: named in the order without a registration', 'negative',
      [K(NP_ORDER, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient,ghost'))] + STOCK_NP[1:], sigs=STOCK_NP_SIGS, quiet=STOCK_NP_QUIET)
world('network provider: registered but not in the order', 'negative',
      STOCK_NP + [K(SVC + 'sleeper\\NetworkProvider', S('ProviderPath', 'C:\\Windows\\System32\\sleeper.dll'))], sigs=dict(STOCK_NP_SIGS, **{'sleeper.dll': UNSIGNED}),
      quiet=STOCK_NP_QUIET, src='Windows loads the providers the order names; a registration outside it is not loaded')
world('network provider: only in the hardware order, with spaces and other case', 'variation',
      [K(NP_ORDER, S('ProviderOrder', 'RDPNP,LanmanWorkstation,webclient')), K(NP_HW, S('ProviderOrder', 'rdpnp, LANMANWORKSTATION ,WebClient, logincontroll'))] + STOCK_NP[2:] +
      [K(SVC + 'logincontroll\\NetworkProvider', S('ProviderPath', 'C:\\Windows\\System32\\NPPSpy.dll'))],
      sigs=dict(STOCK_NP_SIGS, **{'nppspy.dll': UNSIGNED}), flag={'Network provider: logincontroll': 'High'}, quiet=STOCK_NP_QUIET, of='network provider: NPPSpy under a look-alike name')

# --- tasks hidden from Task Scheduler (Microsoft, Tarrask: the SD value under the Tree key was deleted; the definition file stayed)
world('hidden task: the SD value is gone', 'positive',
      STOCK_TREE + [K(TREE + '\\WinUpdate', S('Id', '{2E1D1D5A-0009-4000-8000-000000000009}'), S('Index', 2, 'DWord'))],
      tasks={'\\WinUpdate': '"C:\\Windows\\Temp\\upd.exe" -s'}, flag={'\\WinUpdate': 'High'}, check='PERS-TASKS', src='Microsoft, Tarrask (the program the task ran is not in the report)')
world('task registrations of an ordinary PC', 'negative', STOCK_TREE)
world('hidden task: in a nested folder, definition file gone', 'variation',
      STOCK_TREE + [K(TREE + '\\Microsoft\\Windows\\Maintenance', S('SD', 'AQAEgA==', 'Binary')), K(TREE + '\\Microsoft\\Windows\\Maintenance\\Sync', S('Id', '{2E1D1D5A-000A-4000-8000-00000000000A}'), S('Index', 3, 'DWord'))],
      flag={'\\Microsoft\\Windows\\Maintenance\\Sync': 'High'}, check='PERS-TASKS', of='hidden task: the SD value is gone')
world('task: value names in lower case', 'variation',
      STOCK_TREE + [K(TREE + '\\lower', S('id', '{2E1D1D5A-000B-4000-8000-00000000000B}'), S('sd', 'AQAEgA==', 'Binary')), K(TREE + '\\lowerhidden', S('id', '{2E1D1D5A-000C-4000-8000-00000000000C}'))],
      flag={'\\lowerhidden': 'High'}, check='PERS-TASKS', of='hidden task: the SD value is gone')
world('task folder without a security descriptor of its own', 'negative',
      STOCK_TREE + [K(TREE + '\\Vendor'), K(TREE + '\\Vendor\\Updater', S('Id', '{2E1D1D5A-000D-4000-8000-00000000000D}'), S('Index', 2, 'DWord'), S('SD', 'AQAEgA==', 'Binary'))],
      src='a key without Id is a folder, not a task')
world('task tree cannot be opened, as administrator', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule')], errors=['PERS-TASKS'])
world('task tree cannot be opened, as a standard user', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule')], admin=False, errors=[], notree=True)

# --- a location with more entries than are read
world('RunServices with more values than are read', 'positive', [], gen={'key': 'HKLM\\' + CV + '\\RunServices', 'count': LIMIT + 1, 'data': 'C:\\x\\a.exe'},
      count=LIMIT, errors=['PERS-ASEP', 'PERS-WINLOGON'], bulk=True, src='the rest is reported as not read, so the check cannot pass')



# ================================================================== 1.10.0: the Autoruns categories
# Stock content below is as remembered from Windows 10 and 11, cross-checked against the default values that the
# public Sigma autostart rules filter out: INFERENCE until a snapshot of a clean installation is compared. Each
# row has a case that flags it (a file or command of the kind an implant would register) and a case that holds
# what a default Windows or ordinary software leaves there.
CCS = 'HKLM\\SYSTEM\\CurrentControlSet'
SESSMGR = CCS + '\\Control\\Session Manager'
WL = 'HKLM\\' + NTCV + '\\Winlogon'
EXPL = 'HKLM\\' + CV + '\\Explorer'
CLS_M = 'HKLM\\SOFTWARE\\Classes\\'
CLS_U = 'HKCU\\Software\\Classes\\'
IFEO = 'HKLM\\' + NTCV + '\\Image File Execution Options'
TSI = 'HKLM\\' + NTCV + '\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion'
GPS = 'HKLM\\' + CV + '\\Group Policy\\Scripts'
AUTH = 'HKLM\\' + CV + '\\Authentication'
WS2 = CCS + '\\Services\\WinSock2\\Parameters'
CRY = 'HKLM\\SOFTWARE\\Microsoft\\Cryptography'
G1 = '{11111111-2222-3333-4444-555555555501}'
G2 = '{11111111-2222-3333-4444-555555555502}'
G3 = '{11111111-2222-3333-4444-555555555503}'
# calc.exe is in System32 on Windows 10 and 11 (a stub that starts the Calculator app); Palisade looks a bare
# name up on the real disk, so the world has it too.
SYSTEM32.update({'rdpclip.exe', 'systempropertiesperformance.exe', 'cleanmgr.exe', 'compattelrunner.exe', 'kernel32.dll', 'user32.dll', 'credssp.dll',
                 'iconcodecservice.dll', 'rasadhlp.dll', 'shell32.dll', 'mscoree.dll', 'scrobj.dll', 'calc.exe'})


def com(clsid, server, root=CLS_M, typ='String', **more):
    """The registration of a COM class: its server under InprocServer32."""
    vals = [S('', server, typ)] + [S(k, v) for k, v in more.items()]
    return K(root + 'CLSID\\' + clsid + '\\InprocServer32', *vals)


def packed(path):
    """A Winsock protocol catalog entry as the registry reader returns it: the path, a zero byte, the rest of the record."""
    return base64.b64encode(path.encode('ascii') + b'\x00' + bytes(range(1, 60)) + b'\x00' * 300).decode('ascii')


# --- Logon
world('policy shell: a program in a public folder', 'positive', [K('HKCU\\' + CV + '\\Policies\\System', S('Shell', 'C:\\Users\\Public\\shell.exe'))],
      flag={'Shell set by policy': 'High'}, check='PERS-WINLOGON', src='Autoruns Logon; the "Custom user interface" policy')
world('policy key with the stock UAC values and no shell', 'negative',
      [K('HKLM\\' + CV + '\\Policies\\System', S('EnableLUA', 1, 'DWord'), S('ConsentPromptBehaviorAdmin', 5, 'DWord'), S('Shell', ''))])
world('Winlogon: a Taskman value', 'positive', [K(WL, S('Shell', 'explorer.exe'), S('Userinit', 'C:\\Windows\\system32\\userinit.exe,'), S('Taskman', 'C:\\ProgramData\\tm.exe'))],
      flag={'Winlogon start value: Taskman': 'High'}, check='PERS-WINLOGON', src='Autoruns Logon; Sigma asep currentversion_nt')
world('Winlogon: mpnotify written in another case', 'variation', [K(WL, S('MPNotify', 'C:\\Windows\\Temp\\mp.exe'))],
      flag={'Winlogon start value: MPNotify': 'High'}, check='PERS-WINLOGON', of='Winlogon: a Taskman value')
world('Winlogon: the stock page file helper', 'negative', [K(WL, S('Shell', 'explorer.exe'), S('VmApplet', 'SystemPropertiesPerformance.exe /pagefile'), S('AutoRestartShell', 1, 'DWord'))])
world('Winlogon: the stock page file helper in lower case', 'variation', [K(WL, S('VmApplet', 'systempropertiesperformance.exe  /pagefile'))],
      of='Winlogon: the stock page file helper')
world('Winlogon: page file helper replaced by a program', 'positive', [K(WL, S('VmApplet', 'C:\\ProgramData\\vm.exe'))], sigs={'vm.exe': UNSIGNED},
      flag={'Winlogon page file helper': 'High'}, check='PERS-WINLOGON', src='Autoruns Logon')
world('Winlogon: page file helper replaced by rundll32 and a DLL in a public folder', 'variation', [K(WL, S('VmApplet', 'rundll32.exe C:\\Users\\Public\\x.dll,Start'))],
      sigs={'rundll32.exe': WIN, 'x.dll': UNSIGNED}, flag={'Winlogon page file helper': 'High'}, check='PERS-WINLOGON', of='Winlogon: page file helper replaced by a program')
world('Terminal Server install-mode Run key with an entry', 'positive', [K(TSI + '\\Run', S('upd', 'C:\\Users\\Public\\u.exe'))], sigs={'u.exe': UNSIGNED},
      flag={'Terminal Server install-mode Run entry: upd': 'Medium'}, src='Autoruns Logon')
world('Terminal Server install-mode keys, empty', 'negative', [K(TSI + '\\Run'), K(TSI + '\\RunOnce')])
world('Remote Desktop: an initial program', 'positive', [K(CCS + '\\Control\\Terminal Server\\WinStations\\RDP-Tcp', S('InitialProgram', 'C:\\ProgramData\\rdp.exe'), S('fInheritInitialProgram', 1, 'DWord'))],
      flag={'Remote Desktop start program': 'High'}, src='Autoruns Logon; Sigma asep currentcontrolset')
world('Remote Desktop: the stock listener settings', 'negative', [K(CCS + '\\Control\\Terminal Server\\WinStations\\RDP-Tcp', S('InitialProgram', ''), S('PortNumber', 3389, 'DWord'))])
world('Remote Desktop: the stock session program', 'negative', [K(CCS + '\\Control\\Terminal Server\\Wds\\rdpwd', S('StartupPrograms', 'rdpclip'))])
world('Remote Desktop: a second session program after the stock one', 'positive', [K(CCS + '\\Control\\Terminal Server\\Wds\\rdpwd', S('StartupPrograms', 'rdpclip,C:\\Users\\Public\\b.exe'))],
      sigs={'b.exe': UNSIGNED}, flag={'Remote Desktop session program: C:\\Users\\Public\\b.exe': 'High'}, src='Autoruns Logon; Sigma asep currentcontrolset')
world('Remote Desktop: the session program replaced by a Windows program', 'positive', [K(CCS + '\\Control\\Terminal Server\\Wds\\rdpwd', S('StartupPrograms', 'calc'))],
      sigs={'calc.exe': WIN}, flag={'Remote Desktop session program: calc': 'High'}, src='Atomic Red Team T1547.001 test 18 writes "calc" here; its cleanup writes "rdpclip" back')
world('Remote Desktop: session programs with spaces around the comma', 'variation', [K(CCS + '\\Control\\Terminal Server\\Wds\\rdpwd', S('StartupPrograms', ' RDPCLIP , C:\\Users\\Public\\b.exe '))],
      sigs={'b.exe': UNSIGNED}, flag={'Remote Desktop session program: C:\\Users\\Public\\b.exe': 'High'}, of='Remote Desktop: a second session program after the stock one')
world('device connection: a program on connect', 'positive', [K('HKLM\\SOFTWARE\\Microsoft\\Windows CE Services', S('AutoStartOnConnect', 'C:\\ProgramData\\sync.exe'))],
      flag={'Device connection program: AutoStartOnConnect': 'Medium'}, src='Autoruns Logon; Sigma asep common')
world('device connection: the key with other settings', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\Windows CE Services', S('GuestOnly', 0, 'DWord'))])
world('Group Policy: a startup script in a public folder', 'positive',
      [K(GPS + '\\Startup\\0', S('GPO-ID', 'LocalGPO'), S('FileSysPath', 'C:\\Windows\\System32\\GroupPolicy\\Machine')),
       K(GPS + '\\Startup\\0\\0', S('Script', 'C:\\Users\\Public\\start.bat'), S('Parameters', ''), S('IsPowershell', 0, 'DWord'))],
      flag={'Group Policy script: 0\\0': 'High'}, src='Autoruns Logon; Sigma asep currentversion')
world('Group Policy: a logon script in the policy folder', 'review',
      [K('HKCU\\' + CV + '\\Group Policy\\Scripts\\Logon\\0\\0', S('Script', 'C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\Logon\\map.cmd'), S('Parameters', ''))],
      flag={'Group Policy script: 0\\0': 'Medium'})
world('Group Policy: the script keys with nothing assigned', 'negative', [K(GPS + '\\Startup'), K(GPS + '\\Shutdown'), K(GPS + '\\Startup\\0', S('GPO-ID', 'LocalGPO'))])
# --- Boot execute
world('boot verification program set', 'positive', [K(CCS + '\\Control\\BootVerificationProgram', S('ImagePath', 'C:\\Windows\\Temp\\bv.exe'))],
      flag={'Boot verification program': 'High'}, src='Autoruns Boot Execute')
world('boot verification program set to a signed program', 'variation', [K(CCS + '\\Control\\BootVerificationProgram', S('ImagePath', 'C:\\Program Files\\Internet Explorer\\iexplore.exe'))],
      sigs={'iexplore.exe': WIN}, flag={'Boot verification program': 'High'}, of='boot verification program set',
      src='Atomic Red Team T1547.001 test 19 writes this value; its cleanup deletes the key')
world('service manager extension: an unsigned DLL', 'positive', [K(CCS + '\\Control', S('ServiceControlManagerExtension', 'C:\\Windows\\System32\\scmx.dll'), S('CurrentUser', 'USERNAME'))],
      sigs={'scmx.dll': UNSIGNED}, flag={'Service manager extension': 'High'}, src='Autoruns Boot Execute')
world('service manager extension: a Windows DLL', 'negative', [K(CCS + '\\Control', S('ServiceControlManagerExtension', '%SystemRoot%\\system32\\scext.dll', 'ExpandString'))],
      sigs={'scext.dll': WIN})
world('setup phase: a script through cmd', 'positive', [K('HKLM\\SYSTEM\\Setup', S('CmdLine', 'cmd.exe /c C:\\Users\\Public\\s.bat'), S('SetupType', 2, 'DWord'))],
      sigs={'cmd.exe': WIN}, flag={'Setup phase command': 'High'}, src='Autoruns Logon; Sigma asep common')
world('setup phase: the stock key outside of setup', 'negative', [K('HKLM\\SYSTEM\\Setup', S('CmdLine', ''), S('SetupType', 0, 'DWord'), S('OsLoaderPath', '\\'))])
# Safe Mode AlternateShell: judged by Get-PlHideEarlyBoot since 1.24.0 (tests/Hiding.Tests.ps1), no row here.
# --- Image hijacks
world('crash debugger: an unsigned program in a public folder', 'positive', [K('HKLM\\' + NTCV + '\\AeDebug', S('Debugger', '"C:\\Users\\Public\\dbg.exe" -p %ld -e %ld'), S('Auto', '1'))],
      sigs={'dbg.exe': UNSIGNED}, flag={'Crash debugger': 'High'}, src='Microsoft Learn: Configuring Automatic Debugging; Sigma aedebug')
world('crash debugger: the Visual Studio debugger', 'negative', [K('HKLM\\' + NTCV + '\\AeDebug', S('Debugger', '"C:\\WINDOWS\\system32\\vsjitdebugger.exe" -p %ld -e %ld'), S('UserDebuggerHotKey', 0, 'DWord'))],
      sigs={'vsjitdebugger.exe': MS}, quiet=['Crash debugger'])
world('crash debugger: the stock key', 'negative', [K('HKLM\\' + NTCV + '\\AeDebug', S('UserDebuggerHotKey', 0, 'DWord'))])
world('Error Reporting: a reflect debugger', 'positive', [K('HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\Hangs', S('ReflectDebugger', 'C:\\ProgramData\\wer.exe'))],
      flag={'Error Reporting debugger: ReflectDebugger': 'High'}, src='Sigma reflectdebugger, hangs_debugger')
world('Error Reporting: the stock key', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting', S('EnableZip', 1, 'DWord'))])
world('.NET crash debugger: an unsigned program', 'positive', [K('HKLM\\SOFTWARE\\Microsoft\\.NETFramework', S('DbgManagedDebugger', '"C:\\Program Files\\Tool\\d.exe" PID %d APPDOM %d'))],
      sigs={'d.exe': UNSIGNED}, flag={'.NET crash debugger': 'Medium'}, src='Sigma dbgmanageddebugger')
world('.NET crash debugger: the Visual Studio debugger', 'negative',
      [K('HKLM\\SOFTWARE\\Microsoft\\.NETFramework', S('DbgManagedDebugger', '"C:\\WINDOWS\\system32\\vsjitdebugger.exe" PID %d APPDOM %d EXTEXT "%s" EVTHDL %d'), S('InstallRoot', 'C:\\Windows\\Microsoft.NET\\Framework64\\'))],
      sigs={'vsjitdebugger.exe': MS}, quiet=['.NET crash debugger'])
world('verifier DLL set for a program', 'positive', [K(IFEO + '\\notepad.exe', S('VerifierDlls', 'evilverif.dll'), S('GlobalFlag', 256, 'DWord'))],
      flag={'Verifier DLL: notepad.exe': 'Medium'}, src='the Application Verifier provider route (DoubleAgent)')
world('image options with a mitigation setting only', 'negative', [K(IFEO + '\\chrome.exe', S('MitigationOptions', 256, 'QWord'))])
world('per-user command for ms-settings', 'positive', [K(CLS_U + 'ms-settings\\shell\\open\\command', S('', 'C:\\Windows\\System32\\cmd.exe /c start C:\\Users\\Public\\p.exe'), S('DelegateExecute', ''))],
      sigs={'cmd.exe': WIN}, flag={'Per-user command for a Windows file type': 'High'}, src='the fodhelper route for ms-settings')
world('per-user command for mscfile through PowerShell', 'variation', [K(CLS_U + 'mscfile\\shell\\open\\command', S('', 'powershell.exe -nop -w hidden -enc ' + B64))],
      flag={'Per-user command for a Windows file type': 'High'}, of='per-user command for ms-settings')
world('per-user class key for ms-settings without a command', 'negative', [K(CLS_U + 'ms-settings\\shell\\open\\command', S('', ''))])
world('program files: the stock commands for all users', 'negative',
      [K(CLS_M + 'exefile\\shell\\open\\command', S('', '"%1" %*'), S('IsolatedCommand', '"%1" %*')), K(CLS_M + 'scrfile\\shell\\open\\command', S('', '"%1" /S'))])
world('program files: a wrapper in front of every program', 'positive', [K(CLS_M + 'exefile\\shell\\open\\command', S('', '"C:\\ProgramData\\wrap.exe" "%1" %*'))],
      flag={'Command for program files': 'High'}, src='Autoruns Image Hijacks; Sigma asep classes')
world('per-user class for .exe', 'positive', [K(CLS_U + '.exe', S('', 'evilfile'))], flag={'Per-user class for a program file type': 'High'}, src='Autoruns Image Hijacks; Sigma asep classes')
world('per-user class for a text file type', 'negative', [K(CLS_U + '.txt', S('', 'txtfile'))])
world('machine class for .exe: the stock value', 'negative', [K(CLS_M + '.exe', S('', 'exefile'), S('Content Type', 'application/x-msdownload')), K(CLS_M + '.cmd', S('', 'cmdfile'))])
world('machine class for .exe changed', 'positive', [K(CLS_M + '.exe', S('', 'runner'))], flag={'Class of a program file type': 'High'}, src='Autoruns Image Hijacks; Sigma asep classes')
world('per-user windir variable', 'positive', [K(HKCU_ENV, S('TEMP', '%USERPROFILE%\\AppData\\Local\\Temp', 'ExpandString'), S('windir', 'C:\\Users\\alice\\AppData\\Local\\w'))],
      flag={'Per-user system folder variable: windir': 'High'}, src='the environment variable route for tasks that start %windir% paths')
world('.NET start-up hook for the computer', 'positive', [K(HKLM_ENV, S('DOTNET_STARTUP_HOOKS', 'C:\\ProgramData\\h.dll'))],
      flag={'.NET start-up hook': 'Medium'}, src='the documented .NET start-up hook variable')
world('computer environment with ordinary values only', 'negative',
      [K(HKLM_ENV, S('ComSpec', '%SystemRoot%\\system32\\cmd.exe', 'ExpandString'), S('windir', '%SystemRoot%', 'ExpandString'), S('OS', 'Windows_NT'), S('PSModulePath', '%ProgramFiles%\\WindowsPowerShell\\Modules', 'ExpandString'))])
# --- Known DLLs
STOCK_KNOWN = K(SESSMGR + '\\KnownDLLs', S('DllDirectory', '%SystemRoot%\\system32', 'ExpandString'), S('DllDirectory32', '%SystemRoot%\\syswow64', 'ExpandString'),
                S('kernel32', 'kernel32.dll'), S('user32', 'user32.dll'), S('_wowarmhw', 'wowarmhw.dll'), S('_xtajit', 'xtajit.dll'))
KNOWN_SIGS = {'kernel32.dll': WIN, 'user32.dll': WIN}
world('known DLLs: the stock list, with entries for files this PC does not have', 'negative', [STOCK_KNOWN], sigs=KNOWN_SIGS)
world('known DLLs: an added entry for an unsigned file in the system folder', 'positive',
      [K(SESSMGR + '\\KnownDLLs', S('kernel32', 'kernel32.dll'), S('evil', 'evil.dll'))], sigs=dict(KNOWN_SIGS, **{'evil.dll': UNSIGNED}),
      flag={'Known DLL: evil': 'High'}, src='Autoruns Known DLLs')
world('known DLLs: an added entry with a full path', 'variation',
      [K(SESSMGR + '\\KnownDLLs', S('kernel32', 'kernel32.dll'), S('evil', 'C:\\Users\\Public\\e.dll'))], sigs=dict(KNOWN_SIGS, **{'e.dll': UNSIGNED}),
      flag={'Known DLL: evil': 'High'}, of='known DLLs: an added entry for an unsigned file in the system folder')
world('known DLLs: an exclusion list', 'positive', [K(SESSMGR, S('ExcludeFromKnownDlls', ['version.dll'], 'MultiString'))],
      flag={'Known DLL exclusion': 'High'}, src='the documented ExcludeFromKnownDlls value')
world('session manager: stock values', 'negative', [K(SESSMGR, S('ProtectionMode', 1, 'DWord'), S('ObjectDirectories', ['\\Windows', '\\RPC Control'], 'MultiString'))])
# --- Sign-in
world('credential provider: the Windows password provider', 'negative',
      [K(AUTH + '\\Credential Providers\\{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}', S('', 'PasswordProvider')),
       com('{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}', '%SystemRoot%\\system32\\credprovs.dll', typ='ExpandString')], sigs={'credprovs.dll': WIN})
world('credential provider: an unsigned DLL', 'positive', [K(AUTH + '\\Credential Providers\\' + G1, S('', 'Sign-in helper')), com(G1, 'C:\\ProgramData\\cp\\cp.dll')],
      sigs={'cp.dll': UNSIGNED}, flag={'Credential provider: ' + G1: 'High'}, check='PERS-WINLOGON', src='Autoruns Winlogon; Sigma asep currentversion')
world('credential provider filter: a signed product', 'review', [K(AUTH + '\\Credential Provider Filters\\' + G2, S('', 'MFA')), com(G2, 'C:\\Program Files\\Vendor MFA\\mfacp.dll')],
      sigs={'mfacp.dll': tp('Vendor Security Inc.')}, flag={'Credential provider: ' + G2: 'Low'}, check='PERS-WINLOGON')
world('credential provider: a provider whose class is not registered', 'negative', [K(AUTH + '\\PLAP Providers\\' + G3, S('', 'left over'))])
world('Group Policy extensions: Windows ones', 'negative',
      [K(WL + '\\GPExtensions\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', S('DllName', '%SystemRoot%\\System32\\gptext.dll', 'ExpandString'), S('ProcessGroupPolicy', 'ProcessRegistryPolicy')),
       K(WL + '\\GPExtensions\\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}', S('DllName', 'scecli.dll'))], sigs={'gptext.dll': WIN, 'scecli.dll': WIN})
world('Group Policy extension: an unsigned DLL', 'positive', [K(WL + '\\GPExtensions\\' + G1, S('DllName', 'C:\\ProgramData\\gp.dll'))], sigs={'gp.dll': UNSIGNED},
      flag={'Group Policy extension: ' + G1: 'High'}, check='PERS-WINLOGON', src='Autoruns Winlogon; Sigma asep currentversion_nt')
world('Group Policy extension: a signed product', 'review', [K(WL + '\\GPExtensions\\' + G2, S('DllName', 'C:\\Program Files\\Policy Tool\\cse.dll'))],
      sigs={'cse.dll': tp('Policy Tool Ltd')}, flag={'Group Policy extension: ' + G2: 'Low'}, check='PERS-WINLOGON')
# --- LSA
world('security providers: the stock value', 'negative', [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', 'credssp.dll'))], sigs={'credssp.dll': WIN})
world('security providers: the list of an older Windows, files gone', 'negative',
      [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', 'msapsspc.dll, schannel.dll, digest.dll, msnsspc.dll, credssp.dll'))], sigs={'credssp.dll': WIN, 'schannel.dll': WIN})
world('security providers: a DLL behind 70 names that are not there (1.33.0)', 'variation',
      [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', ', '.join(['pad%d.dll' % i for i in range(70)] + ['credssp.dll', 'evilssp.dll'])))],
      sigs={'credssp.dll': WIN, 'evilssp.dll': UNSIGNED}, flag={'Security provider: evilssp.dll': 'High'}, src='T1547.005')
world('security providers: more names than are read (1.33.0)', 'gap',
      [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', ', '.join(['pad%d.dll' % i for i in range(1001)] + ['evilssp.dll'])))],
      sigs={'evilssp.dll': UNSIGNED}, errors=['PERS-ASEP'], src='T1547.005')
world('security providers: a DLL in front of a NUL, which regedit shows with the stock one (1.33.0)', 'variation',
      [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', 'evilssp.dll\0, credssp.dll'))],
      sigs={'credssp.dll': WIN, 'evilssp.dll': UNSIGNED}, flag={'Security provider: evilssp.dll': 'High'}, src='T1547.005')
world('security providers: a DLL added after the stock one', 'positive', [K(CCS + '\\Control\\SecurityProviders', S('SecurityProviders', 'credssp.dll, evilssp.dll'))],
      sigs={'credssp.dll': WIN, 'evilssp.dll': UNSIGNED}, flag={'Security provider: evilssp.dll': 'High'}, src='Autoruns LSA Providers; Sigma asep currentcontrolset')
world('LSA extensions: Windows ones', 'negative', [K(CCS + '\\Control\\LsaExtensionConfig\\LsaSrv', S('Extensions', ['lsasrv.dll', 'efslsaext.dll'], 'MultiString'))],
      sigs={'lsasrv.dll': WIN, 'efslsaext.dll': WIN})
world('LSA extensions: a DLL from a temp folder added', 'positive',
      [K(CCS + '\\Control\\LsaExtensionConfig\\LsaSrv', S('Extensions', ['lsasrv.dll', 'efslsaext.dll', 'C:\\Windows\\Temp\\x.dll'], 'MultiString'))],
      sigs={'lsasrv.dll': WIN, 'efslsaext.dll': WIN, 'x.dll': UNSIGNED}, flag={'LSA extension: C:\\Windows\\Temp\\x.dll': 'High'}, src='Sigma lsa_extension')
world('directory service extension: an unsigned DLL', 'positive', [K(CCS + '\\Services\\NTDS', S('LsaDbExtPt', 'C:\\Windows\\System32\\ntdsx.dll'))], sigs={'ntdsx.dll': UNSIGNED},
      flag={'Directory service extension: LsaDbExtPt': 'High'}, src='the extension values of the directory service, from memory: INFERENCE')
world('directory service extension: a Windows DLL', 'negative', [K(CCS + '\\Services\\NTDS', S('LsaDbExtPt', 'C:\\Windows\\System32\\lsadb.dll'))], sigs={'lsadb.dll': WIN},
      quiet=['Directory service extension: LsaDbExtPt'])
# --- Explorer
world('delay-load shell objects: a stock entry whose class is not registered', 'negative',
      [K('HKLM\\' + CV + '\\ShellServiceObjectDelayLoad', S('WebCheck', '{E6FB5E20-DE35-11CF-9C87-00AA005127ED}'))])
world('delay-load shell object: an unsigned DLL in the roaming profile', 'positive',
      [K('HKCU\\' + CV + '\\ShellServiceObjectDelayLoad', S('Upd', G1)), com(G1, 'C:\\Users\\alice\\AppData\\Roaming\\u.dll', root=CLS_U)], sigs={'u.dll': UNSIGNED},
      flag={'Shell object loaded at sign-in: Upd': 'High'}, src='Autoruns Explorer; Sigma asep currentversion')
world('delay-load shell object: a signed product', 'review',
      [K('HKLM\\' + CV + '\\ShellServiceObjectDelayLoad', S('Sync', G2)), com(G2, 'C:\\Program Files\\Sync\\syncshell.dll')], sigs={'syncshell.dll': tp('Sync Corp')},
      flag={'Shell object loaded at sign-in: Sync': 'Low'})
world('shell service objects: a Windows one', 'negative', [K(EXPL + '\\ShellServiceObjects\\{8D80504A-0826-40C5-97E1-EBC68F953792}', S('AutoStart', '')),
                                                           com('{8D80504A-0826-40C5-97E1-EBC68F953792}', '%SystemRoot%\\system32\\shell32.dll', typ='ExpandString')], sigs={'shell32.dll': WIN})
world('shell service object: an unsigned DLL', 'positive', [K(EXPL + '\\ShellServiceObjects\\' + G1, S('AutoStart', '')), com(G1, 'C:\\ProgramData\\sso.dll')],
      sigs={'sso.dll': UNSIGNED}, flag={'Shell service object: ' + G1: 'High'}, src='Autoruns Explorer; Sigma asep currentversion')
world('shell execute hooks: an unsigned DLL', 'positive', [K(EXPL + '\\ShellExecuteHooks', S(G1, 'Hook')), com(G1, 'C:\\Program Files\\Hook\\h.dll')],
      sigs={'h.dll': UNSIGNED}, flag={'Shell execute hook: ' + G1: 'High'}, src='Autoruns Explorer; Sigma asep currentversion')
world('shell execute hooks: a signed product', 'review', [K(EXPL + '\\ShellExecuteHooks', S(G2, '')), com(G2, 'C:\\Program Files\\AV\\avhook.dll')],
      sigs={'avhook.dll': tp('AV Vendor')}, flag={'Shell execute hook: ' + G2: 'Low'})
world('shell execute hooks: the key without entries', 'negative', [K(EXPL + '\\ShellExecuteHooks'), K(EXPL + '\\SharedTaskScheduler')])
world('shared task scheduler: an unsigned DLL', 'positive', [K(EXPL + '\\SharedTaskScheduler', S(G1, 'Preloader')), com(G1, 'C:\\Windows\\System32\\stsx.dll')],
      sigs={'stsx.dll': UNSIGNED}, flag={'Shared task scheduler object: ' + G1: 'High'}, src='Autoruns Explorer; Sigma asep currentversion')
EDGE_BHO = '{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}'
world('browser helper objects: the Edge one that Windows ships', 'negative',
      [K(EXPL + '\\Browser Helper Objects\\' + EDGE_BHO, S('NoExplorer', 1, 'DWord')), com(EDGE_BHO, 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\130.0.2849.80\\BHO\\ie_to_edge_bho_64.dll')],
      sigs={'ie_to_edge_bho_64.dll': MS}, quiet=['Browser helper object: ' + EDGE_BHO])
world('browser helper object: an unsigned DLL in the local profile', 'positive', [K(EXPL + '\\Browser Helper Objects\\' + G1), com(G1, 'C:\\Users\\alice\\AppData\\Local\\bho.dll')],
      sigs={'bho.dll': UNSIGNED}, flag={'Browser helper object: ' + G1: 'High'}, src='Autoruns Internet Explorer; Sigma asep currentversion')
OD = '{BBACC218-34EA-4666-9D7A-C78F2274A524}'
world('icon overlays: OneDrive installed for the user', 'negative',
      [K(EXPL + '\\ShellIconOverlayIdentifiers\\ OneDrive1', S('', OD)), com(OD, 'C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\24.226.1110.0004\\FileSyncShell64.dll')],
      sigs={'filesyncshell64.dll': MS}, quiet=['Icon overlay handler:  OneDrive1'])
world('icon overlay: an unsigned DLL in the local profile', 'positive', [K(EXPL + '\\ShellIconOverlayIdentifiers\\  Upd', S('', G1)), com(G1, 'C:\\Users\\alice\\AppData\\Local\\ov.dll')],
      sigs={'ov.dll': UNSIGNED}, flag={'Icon overlay handler:   Upd': 'High'}, src='Autoruns Explorer; Sigma asep currentversion')
PIN = '{90AA3A4E-1CBA-4233-B8BB-535773D48449}'
world('shell extensions: a Windows context menu handler named by its class id', 'negative',
      [K(CLS_M + '*\\shellex\\ContextMenuHandlers\\' + PIN, S('', 'Taskband Pin')), com(PIN, '%SystemRoot%\\system32\\shell32.dll', typ='ExpandString')], sigs={'shell32.dll': WIN})
world('shell extension: an unsigned handler in Program Files', 'review',
      [K(CLS_M + '*\\shellex\\ContextMenuHandlers\\7-Zip', S('', '{23170F69-40C1-278A-1000-000100020000}')), com('{23170F69-40C1-278A-1000-000100020000}', 'C:\\Program Files\\7-Zip\\7-zip.dll')],
      sigs={'7-zip.dll': UNSIGNED}, flag={'Shell extension: 7-Zip': 'Low'})
world('shell extension: an unsigned handler in the roaming profile', 'positive',
      [K(CLS_U + 'Directory\\shellex\\ContextMenuHandlers\\Upd', S('', G1)), com(G1, 'C:\\Users\\alice\\AppData\\Roaming\\ctx.dll', root=CLS_U)],
      sigs={'ctx.dll': UNSIGNED}, flag={'Shell extension: Upd': 'High'}, src='Autoruns Explorer; Sigma asep classes')
world('shell extension: a script component as handler', 'positive',
      [K(CLS_M + 'Folder\\shellex\\ContextMenuHandlers\\Scr', S('', G2)), com(G2, 'C:\\Windows\\System32\\scrobj.dll', ScriptletURL='https://example.invalid/a.sct')],
      sigs={'scrobj.dll': WIN}, flag={'Shell extension: Scr': 'Medium'}, src='Sigma scrobj_dll: a class served by the script runtime')
world('shell extension: a signed product installed for one user', 'negative',
      [K(CLS_U + '*\\shellex\\ContextMenuHandlers\\CloudSync', S('', G3)), com(G3, 'C:\\Users\\alice\\AppData\\Local\\CloudSync\\ext.dll', root=CLS_U)],
      sigs={'ext.dll': tp('CloudSync LLC')}, quiet=['Shell extension: CloudSync'])
world('drive tools: the stock commands', 'negative',
      [K(EXPL + '\\MyComputer\\cleanuppath', S('', '%SystemRoot%\\System32\\cleanmgr.exe /D %c', 'ExpandString')), K(EXPL + '\\MyComputer\\DefragPath', S('', '%systemroot%\\system32\\dfrgui.exe', 'ExpandString'))],
      sigs={'cleanmgr.exe': WIN, 'dfrgui.exe': WIN})
world('drive tools: another program for defragmenting', 'positive', [K(EXPL + '\\MyComputer\\DefragPath', S('', 'C:\\ProgramData\\d.exe'))],
      flag={'Drive tool command': 'Medium'}, src='Sigma mycomputer')
ABOUT = '{3050F406-98B5-11CF-BB82-00AA00BDCE0B}'
world('protocol handlers: a Windows one', 'negative', [K(CLS_M + 'PROTOCOLS\\Handler\\about', S('CLSID', ABOUT)), com(ABOUT, '%SystemRoot%\\System32\\mshtml.dll', typ='ExpandString')],
      sigs={'mshtml.dll': WIN})
world('protocol handler: an unsigned DLL in ProgramData', 'positive', [K(CLS_M + 'PROTOCOLS\\Handler\\upd', S('CLSID', G1)), com(G1, 'C:\\ProgramData\\ph.dll')],
      sigs={'ph.dll': UNSIGNED}, flag={'URL protocol handler or filter: upd': 'High'}, src='Autoruns Internet Explorer; Sigma asep common')
# --- crash helper DLLs (1.35.0, R-538: the entries of Windows 11 26H2, and an entry an app left behind)
WERM = '\\Microsoft\\Windows\\Windows Error Reporting\\RuntimeExceptionHelperModules'
world('crash helper DLLs: the list of a stock Windows 11 26H2', 'negative',
      [K('HKLM\\SOFTWARE' + WERM, S('C:\\Windows\\System32\\wbiosrvc.dll', 0, 'DWord'), S('C:\\Windows\\System32\\msiwer.dll', 0, 'DWord'),
         S('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\159.0.4402.78\\msedge_wer.dll', 0, 'DWord'))],
      sigs={'wbiosrvc.dll': WIN, 'msiwer.dll': WIN, 'msedge_wer.dll': ['Microsoft', 'Microsoft Corporation', 'Microsoft Corporation']},
      quiet=['Crash helper DLL: C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\159.0.4402.78\\msedge_wer.dll'])
world('crash helper DLL: an unsigned one in a folder users can write to', 'positive', [K('HKLM\\SOFTWARE' + WERM, S('C:\\ProgramData\\x\\helper.dll', 0, 'DWord'))],
      sigs={'helper.dll': UNSIGNED}, flag={'Crash helper DLL: C:\\ProgramData\\x\\helper.dll': 'High'}, src='WerRegisterRuntimeExceptionModule, Microsoft Learn')
world('crash helper DLL of the user: an unsigned one', 'positive', [K('HKCU\\SOFTWARE' + WERM, S('C:\\Users\\alice\\AppData\\Local\\x\\helper.dll', 0, 'DWord'))],
      sigs={'helper.dll': UNSIGNED}, flag={'Crash helper DLL (user): C:\\Users\\alice\\AppData\\Local\\x\\helper.dll': 'Medium'})
world('crash helper DLL of the user: left behind by an app that is gone', 'negative', [K('HKCU\\SOFTWARE' + WERM, S('C:\\Users\\alice\\AppData\\Local\\App\\app-1.0\\app_wer.dll', 0, 'DWord'))])
# --- the places added in 1.35.0 (R-559); the negative cases hold what Windows 11 26H2 has there
CPLS = '\\Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cpls'
world('Control Panel items: the subkeys of a stock Windows', 'negative', [K('HKLM\\SOFTWARE' + CPLS + '\\desk.cpl', S('RunLevel', 0, 'DWord')), K('HKLM\\SOFTWARE' + CPLS)])
world('Control Panel item: an unsigned one of the user', 'positive', [K('HKCU\\Software' + CPLS, S('upd', 'C:\\Users\\alice\\AppData\\Roaming\\upd.cpl'))],
      sigs={'upd.cpl': UNSIGNED}, flag={'Control Panel item: upd': 'High'}, src='T1218.002; How to register DLL Control Panel items, Microsoft Learn')
world('Control Panel item: of a signed driver', 'negative', [K('HKLM\\SOFTWARE' + CPLS, S('Audio', 'C:\\Program Files\\Audio\\audio.cpl'))],
      sigs={'audio.cpl': tp('Audio GmbH')}, quiet=['Control Panel item: Audio'])
EVV = 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Event Viewer'
world('Event Viewer help program: the empty value of a stock Windows', 'negative', [K(EVV, S('MicrosoftRedirectionProgram', '', 'ExpandString'), S('MicrosoftRedirectionURL', 'http://go.microsoft.com/fwlink/events.asp'))])
world('Event Viewer help program: a program by policy', 'positive', [K('HKLM\\SOFTWARE\\Policies\\Microsoft\\EventViewer', S('MicrosoftRedirectionProgram', 'C:\\ProgramData\\h.exe', 'ExpandString'))],
      sigs={'h.exe': UNSIGNED}, flag={'Event Viewer help program': 'Medium'}, src='EventViewer.admx')
EAPH = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\EapHost\\Methods\\'
world('network sign-in methods: those of a stock Windows', 'negative',
      [K(EAPH + '311\\21', S('PeerDllPath', '%SystemRoot%\\System32\\TtlsAuth.dll', 'ExpandString')), K(EAPH + '311\\254\\14122\\1', S('PeerDllPath', '%SystemRoot%\\System32\\WcnEapPeerProxy.dll', 'ExpandString'))],
      sigs={'ttlsauth.dll': WIN, 'wcneappeerproxy.dll': WIN})
world('network sign-in method: an unsigned DLL', 'positive', [K(EAPH + '9999\\21', S('PeerDllPath', 'C:\\ProgramData\\e.dll', 'ExpandString'))],
      sigs={'e.dll': UNSIGNED}, flag={'Network sign-in method: 9999\\21\\PeerDllPath': 'High'}, src='EAP peer method registry keys, Microsoft Learn')
RASE = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\RasMan\\PPP\\EAP'
world('remote access sign-in methods: those of a stock Windows', 'negative',
      [K(RASE, S('Path', '%SystemRoot%\\System32\\rasppp.dll', 'ExpandString')), K(RASE + '\\13', S('Path', '%SystemRoot%\\System32\\rastls.dll', 'ExpandString'))], sigs={'rasppp.dll': WIN, 'rastls.dll': WIN})
world('remote access sign-in method: a signed VPN product', 'positive', [K(RASE + '\\43', S('Path', 'C:\\Program Files\\Vpn\\eapfast.dll', 'ExpandString'))],
      sigs={'eapfast.dll': tp('Vpn Inc')}, flag={'Remote access sign-in method: 43\\Path': 'Low'}, src='sevSigned: it sees passwords, so a signed one is named as well')
VOLC = 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VolumeCaches\\'
world('Disk Cleanup: handlers and commands of a stock Windows', 'negative',
      [K(VOLC + 'Diagnostic Data Viewer database files', S('', G1), S('CleanupString', 'rundll32.exe utcutil.dll,DiskCleanupEnd'), S('PreCleanupString', 'rundll32.exe utcutil.dll,DiskCleanupStart')),
       K(VOLC + 'Windows Error Reporting Files', S('', G1), S('PreCleanupString', 'wermgr.exe -purgestores')), com(G1, '%SystemRoot%\\System32\\scavengeui.dll', typ='ExpandString')],
      sigs={'scavengeui.dll': WIN, 'rundll32.exe': WIN, 'utcutil.dll': WIN, 'wermgr.exe': WIN})
world('Disk Cleanup handler: an unsigned DLL', 'positive', [K(VOLC + 'Upd', S('', G2)), com(G2, 'C:\\ProgramData\\c.dll')],
      sigs={'c.dll': UNSIGNED}, flag={'Disk Cleanup handler: Upd': 'High'}, src='T1546.015')
world('Disk Cleanup command: a script', 'positive', [K(VOLC + 'Upd', S('PreCleanupString', 'C:\\ProgramData\\c.exe'))],
      sigs={'c.exe': UNSIGNED}, flag={'Disk Cleanup command: Upd\\PreCleanupString': 'High'})
MSV = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0'
world('NTLM sub-authentication: the values of a stock Windows', 'negative', [K(MSV, S('Auth132', 'IISSUBA'), S('NtlmMinClientSec', 0x20000000, 'DWord'))])
world('NTLM sub-authentication package: another DLL', 'positive', [K(MSV, S('Auth0', 'subauth'))], sigs={'subauth.dll': UNSIGNED}, flag={'NTLM sub-authentication package: Auth0': 'High'}, src='Msv1_0SubAuthenticationRoutine, Microsoft Learn')
world('language bar add-in: an unsigned DLL', 'positive', [K('HKCU\\Software\\Microsoft\\CTF\\LangBarAddin\\' + G1, S('FilePath', 'C:\\Users\\alice\\AppData\\Roaming\\lb.dll'), S('Enable', 1, 'DWord'))],
      sigs={'lb.dll': UNSIGNED}, flag={'Language bar add-in: ' + G1: 'High'}, src='Autoruns Explorer; Sigma asep common')
world('language bar add-ins: the key without entries', 'negative', [K('HKLM\\SOFTWARE\\Microsoft\\CTF\\LangBarAddin')])
# --- Services
world('service failure command set', 'positive',
      [K(SVC + 'Spooler', S('ImagePath', '%SystemRoot%\\System32\\spoolsv.exe', 'ExpandString'), S('FailureCommand', 'C:\\ProgramData\\f.exe'))],
      flag={'Service failure command: Spooler': 'High'}, src='ATT&CK T1574.011 names the FailureCommand value')
# Read on Windows 10 22H2 (build 19045): two services ship with a failure command that names no program.
world('service failure commands that Windows 10 22H2 ships', 'negative',
      [K(SVC + 'MSiSCSI', S('ImagePath', '%SystemRoot%\\System32\\svchost.exe -k netsvcs -p', 'ExpandString'), S('FailureCommand', 'customScript.cmd')),
       K(SVC + 'WEPHOSTSVC', S('ImagePath', '%SystemRoot%\\system32\\svchost.exe -k WepHostSvcGroup', 'ExpandString'), S('FailureCommand', 'not used'))],
      src='Windows 10 22H2 (19045), read on a stock install')
world('service failure command: the one of MSiSCSI set on another service', 'positive',
      [K(SVC + 'Spooler', S('ImagePath', '%SystemRoot%\\System32\\spoolsv.exe', 'ExpandString'), S('FailureCommand', 'customScript.cmd'))],
      flag={'Service failure command: Spooler': 'High'}, src='ATT&CK T1574.011: Windows stores this command for MSiSCSI only')
world('service failure command: MSiSCSI pointed at a program in ProgramData', 'positive',
      [K(SVC + 'MSiSCSI', S('FailureCommand', 'C:\\ProgramData\\customScript.cmd'))],
      flag={'Service failure command: MSiSCSI': 'High'}, src='ATT&CK T1574.011')
world('services with no failure command and Windows counter DLLs', 'negative',
      [K(SVC + 'Spooler', S('ImagePath', '%SystemRoot%\\System32\\spoolsv.exe', 'ExpandString'), S('Start', 2, 'DWord')),
       K(SVC + 'PerfOS\\Performance', S('Library', 'perfos.dll'), S('Open', 'OpenOSObject')),
       K(SVC + '.NETFramework\\Performance', S('Library', 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\netfxperf.dll'))],
      sigs={'perfos.dll': WIN, 'netfxperf.dll': WIN})
world('performance counter DLL in ProgramData', 'positive', [K(SVC + 'Upd\\Performance', S('Library', 'C:\\ProgramData\\p.dll'), S('Open', 'OpenPerf'))],
      sigs={'p.dll': UNSIGNED}, flag={'Performance counter DLL: Upd\\Performance': 'High'}, src='ATT&CK T1574.011 names the Performance key of a service')
world('performance counter DLL of a signed product', 'negative', [K(SVC + 'DbEngine\\Performance', S('Library', 'C:\\Program Files\\Db\\dbperf.dll'))],
      sigs={'dbperf.dll': tp('Db Corp')}, quiet=['Performance counter DLL: DbEngine\\Performance'])
TC = 'HKLM\\' + NTCV + '\\AppCompatFlags\\TelemetryController'
world('compatibility telemetry: the stock command', 'negative',
      [K(TC + '\\Appraiser', S('Command', '%windir%\\system32\\CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun', 'ExpandString'))], sigs={'compattelrunner.exe': WIN})
world('compatibility telemetry: an added command', 'positive', [K(TC + '\\Upd', S('Command', 'C:\\ProgramData\\t.exe'), S('Nightly', 1, 'DWord'))],
      flag={'Compatibility telemetry command: Upd': 'High'}, src='Sigma telemetry_persistence')
# Read on Windows 11 24H2 (build 26100.4946): every stock subkey holds the DLL in Binary and a function in Command.
world('compatibility telemetry: the Windows 11 24H2 entries, a DLL and the function it runs', 'negative',
      [K(TC + '\\Appraiser', S('Binary', 'appraiser.dll'), S('Command', 'DoScheduledTelemetryRun'), S('Network', 1, 'DWord')),
       K(TC + '\\AppInv', S('Binary', 'aeinv.dll'), S('Command', 'UpdateSoftwareInventoryW invsvc')),
       K(TC + '\\GenTel', S('Binary', 'GeneralTel.dll'), S('Command', 'RunGeneralTelemetry')),
       K(TC + '\\MareBackup', S('Binary', 'aemarebackup.dll'), S('Command', 'BackupMareData'), S('Nightly', 1, 'DWord'))],
      sigs={'appraiser.dll': WIN, 'aeinv.dll': WIN, 'generaltel.dll': WIN, 'aemarebackup.dll': WIN})
world('compatibility telemetry: a DLL that is not part of Windows, with a function name', 'positive',
      [K(TC + '\\Upd', S('Binary', 'C:\\ProgramData\\t.dll'), S('Command', 'Run'), S('Nightly', 1, 'DWord'))], sigs={'t.dll': UNSIGNED},
      flag={'Compatibility telemetry command: Upd': 'High'}, src='Sigma telemetry_persistence; the Windows 11 24H2 layout of the key')
world('compatibility telemetry: a bare DLL name in the system folder that Windows did not sign', 'positive',
      [K(TC + '\\Upd2', S('Binary', 'upd.dll'), S('Command', 'Go'))], sigs={'upd.dll': UNSIGNED},
      flag={'Compatibility telemetry command: Upd2': 'High'}, src='the Windows 11 24H2 layout of the key')
# --- Winsock
NSP = WS2 + '\\NameSpace_Catalog5\\Catalog_Entries64'
LSP = WS2 + '\\Protocol_Catalog9\\Catalog_Entries64'
world('Winsock namespace providers: a Windows one', 'negative',
      [K(NSP + '\\000000000001', S('LibraryPath', '%SystemRoot%\\system32\\napinsp.dll', 'ExpandString'), S('DisplayString', '@%SystemRoot%\\system32\\napinsp.dll,-1000'))], sigs={'napinsp.dll': WIN})
world('Winsock namespace provider of a signed product', 'review', [K(NSP + '\\000000000007', S('LibraryPath', 'C:\\Program Files\\Bonjour\\mdnsNSP.dll'))],
      sigs={'mdnsnsp.dll': tp('Apple Inc.')}, flag={'Winsock namespace provider: 000000000007': 'Low'})
world('Winsock namespace provider: an unsigned DLL', 'positive', [K(NSP + '\\000000000008', S('LibraryPath', 'C:\\ProgramData\\nsp.dll'))], sigs={'nsp.dll': UNSIGNED},
      flag={'Winsock namespace provider: 000000000008': 'High'}, src='Autoruns Winsock Providers; Sigma asep winsock2')
world('Winsock protocol providers: the Windows one', 'negative', [K(LSP + '\\000000000001', S('PackedCatalogItem', packed('%SystemRoot%\\system32\\mswsock.dll'), 'Binary'))],
      sigs={'mswsock.dll': WIN})
world('Winsock protocol provider: an unsigned layered provider', 'positive', [K(LSP + '\\000000000011', S('PackedCatalogItem', packed('C:\\ProgramData\\lsp.dll'), 'Binary'))],
      sigs={'lsp.dll': UNSIGNED}, flag={'Winsock protocol provider: 000000000011': 'High'}, src='Autoruns Winsock Providers; Sigma asep winsock2')
world('Winsock protocol provider: an entry that does not begin with a path', 'negative',
      [K(LSP + '\\000000000012', S('PackedCatalogItem', base64.b64encode(bytes(range(1, 200))).decode('ascii'), 'Binary'))])
world('Winsock autodial: the stock DLL', 'negative', [K(WS2, S('AutodialDLL', '%SystemRoot%\\System32\\rasadhlp.dll', 'ExpandString'))], sigs={'rasadhlp.dll': WIN})
world('Winsock autodial: another DLL', 'positive', [K(WS2, S('AutodialDLL', 'C:\\Windows\\Temp\\ad.dll'))], sigs={'ad.dll': UNSIGNED},
      flag={'Winsock autodial DLL': 'High'}, src='ATT&CK T1574.011 names the value; the filter of Sigma autodial_dll is the stock one')
# --- Print and fax
PP = CCS + '\\Control\\Print\\Providers'
world('print providers: the Windows ones', 'negative', [K(PP, S('Order', ['Internet Print Provider', 'LanMan Print Services'], 'MultiString')),
                                                        K(PP + '\\Internet Print Provider', S('Name', 'inetpp.dll')), K(PP + '\\LanMan Print Services', S('Name', 'win32spl.dll'))],
      sigs={'inetpp.dll': WIN, 'win32spl.dll': WIN})
world('print provider: an unsigned DLL', 'positive', [K(PP + '\\Upd', S('Name', 'C:\\Windows\\System32\\spool\\evilpp.dll'))], sigs={'evilpp.dll': UNSIGNED},
      flag={'Print provider: Upd': 'High'}, src='Autoruns Print Monitors; Sigma asep currentcontrolset')
FAX = 'HKLM\\SOFTWARE\\Microsoft\\Fax\\Device Providers'
world('fax device providers: the Windows one', 'negative', [K(FAX + '\\{2F246B45-5AAC-42AD-9F5A-6C5CCB5E4DB5}', S('ImageName', '%systemroot%\\system32\\FXST30.dll', 'ExpandString'))],
      sigs={'fxst30.dll': WIN})
world('fax device provider: an unsigned DLL', 'positive', [K(FAX + '\\' + G1, S('ImageName', 'C:\\ProgramData\\fx.dll'))], sigs={'fx.dll': UNSIGNED},
      flag={'Fax device provider: ' + G1: 'High'}, src='Sigma fax_dll')
# --- Codecs and other DLL lists
D32 = 'HKLM\\' + NTCV + '\\Drivers32'
world('codecs: stock entries, one for a file this PC does not have', 'negative',
      [K(D32, S('msacm.msadpcm', 'msadp32.acm'), S('wavemapper', 'msacm32.drv'), S('vidc.mrle', 'msrle32.dll'), S('vidc.old', 'gone32.dll'))],
      sigs={'msadp32.acm': WIN, 'msacm32.drv': WIN, 'msrle32.dll': WIN})
world('codec: an unsigned codec in the system folder', 'review', [K(D32, S('vidc.lags', 'lagarith.dll'))], sigs={'lagarith.dll': UNSIGNED},
      flag={'Codec or media driver: vidc.lags': 'Low'})
world('codec: an unsigned DLL in the roaming profile', 'positive', [K('HKCU\\' + NTCV + '\\Drivers32', S('msacm.x', 'C:\\Users\\alice\\AppData\\Roaming\\acm.dll'))],
      sigs={'acm.dll': UNSIGNED}, flag={'Codec or media driver: msacm.x': 'High'}, src='Autoruns Codecs; Sigma asep currentversion_nt')
world('codec: a bare name in the key of the user, with no such file in the system folder', 'positive', [K('HKCU\\' + NTCV + '\\Drivers32', S('msacm.y', 'evil.acm'))],
      flag={'Codec or media driver: msacm.y': 'Low'}, src='a bare name is taken for the system folder only in a key that needs administrator rights')
world('font drivers: an unsigned DLL', 'positive', [K('HKLM\\' + NTCV + '\\Font Drivers', S('Adobe Type Manager', 'evilfd.dll'))], sigs={'evilfd.dll': UNSIGNED},
      flag={'Font driver: Adobe Type Manager': 'High'}, src='Autoruns Logon; Sigma asep currentversion_nt')
world('font drivers: the key without entries', 'negative', [K('HKLM\\' + NTCV + '\\Font Drivers')])
world('icon service library: the stock value', 'negative', [K('HKLM\\' + NTCV + '\\Windows', S('IconServiceLib', 'IconCodecService.dll'), S('AppInit_DLLs', ''))],
      sigs={'iconcodecservice.dll': WIN})
world('icon service library: another DLL', 'positive', [K('HKLM\\' + NTCV + '\\Windows', S('IconServiceLib', 'C:\\ProgramData\\ic.dll'))], sigs={'ic.dll': UNSIGNED},
      flag={'Icon service library': 'High'}, src='Autoruns Logon; Sigma asep currentversion_nt')
LANG = CCS + '\\Control\\ContentIndex\\Language'
world('word breaker override set for a language', 'positive', [K(LANG + '\\English_US', S('WBDLLPathOverride', 'C:\\ProgramData\\wb.dll'), S('Locale', 1033, 'DWord'))],
      sigs={'wb.dll': UNSIGNED}, flag={'Word breaker override: English_US\\WBDLLPathOverride': 'High'}, src='Sigma natural_language')
world('language key with its stock classes', 'negative', [K(LANG + '\\English_US', S('Locale', 1033, 'DWord'), S('WBreakerClass', '{9DAA54E8-CD95-4107-8E7F-BA3F24732D95}'))])
# --- Signature checking
SIPG = '{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'
SIPV = CRY + '\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\'
world('signature format handlers: the Windows one and the Office one', 'negative',
      [K(SIPV + SIPG, S('Dll', 'WINTRUST.DLL'), S('FuncName', 'CryptSIPVerifyIndirectData')),
       K(SIPV + '{9FA65764-C36F-4319-9737-658A34585BB7}', S('Dll', 'C:\\Program Files\\Common Files\\Microsoft Shared\\OFFICE16\\MSOSIP.DLL'), S('FuncName', 'MsoVBADigSigVerifyIndirectData'))],
      sigs={'wintrust.dll': WIN, 'msosip.dll': MS}, quiet=['Signature format handler: {9FA65764-C36F-4319-9737-658A34585BB7}'])
world('signature format handler replaced by an unsigned DLL', 'positive', [K(SIPV + SIPG, S('Dll', 'C:\\Windows\\System32\\evilsip.dll'), S('FuncName', 'AutoApproveHash'))],
      sigs={'evilsip.dll': UNSIGNED}, flag={'Signature format handler: ' + SIPG: 'High'}, src='ATT&CK T1553.003; Sigma sip_persistence')
world('signature format handler replaced by a DLL in ProgramData', 'variation', [K(SIPV + SIPG, S('Dll', 'C:\\ProgramData\\sip.dll'))],
      sigs={'sip.dll': UNSIGNED}, flag={'Signature format handler: ' + SIPG: 'Critical'}, of='signature format handler replaced by an unsigned DLL')
TRG = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'
world('trust providers: the Windows one', 'negative', [K(CRY + '\\Providers\\Trust\\FinalPolicy\\' + TRG, S('$DLL', 'WINTRUST.DLL'), S('$Function', 'SoftpubAuthenticode'))],
      sigs={'wintrust.dll': WIN})
world('trust provider final policy replaced by an unsigned DLL', 'positive', [K(CRY + '\\Providers\\Trust\\FinalPolicy\\' + TRG, S('$DLL', 'C:\\Windows\\System32\\eviltp.dll'))],
      sigs={'eviltp.dll': UNSIGNED}, flag={'Trust provider: ' + TRG: 'High'}, src='ATT&CK T1553.003; Sigma sip_persistence')
# --- Office and the Remote Desktop client
world('Outlook: a home page for the Inbox', 'positive', [K('HKCU\\Software\\Microsoft\\Office\\16.0\\Outlook\\WebView\\Inbox', S('URL', 'https://example.invalid/h.html'), S('Security', 'yes'))],
      flag={'Outlook folder home page: Inbox': 'High'}, src='ATT&CK T1137.004; Sigma outlook_homepage')
world('Outlook: folder view keys without a home page', 'negative', [K('HKCU\\Software\\Microsoft\\Office\\16.0\\Outlook\\WebView\\Inbox', S('URL', ''))])
world('Office add-in: an unsigned DLL in the roaming profile', 'positive',
      [K('HKCU\\Software\\Microsoft\\Office\\Outlook\\Addins\\Upd.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_U + 'Upd.Connect\\CLSID', S('', G1)),
       com(G1, 'C:\\Users\\alice\\AppData\\Roaming\\addin.dll', root=CLS_U)], sigs={'addin.dll': UNSIGNED},
      flag={'Office add-in: Upd.Connect': 'High'}, src='ATT&CK T1137.006; Sigma asep office')
world('Office add-in written in .NET: the assembly is what is judged', 'variation',
      [K('HKCU\\Software\\Microsoft\\Office\\Excel\\Addins\\Net.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_U + 'Net.Connect\\CLSID', S('', G2)),
       com(G2, 'mscoree.dll', root=CLS_U, CodeBase='file:///C:/Users/alice/AppData/Local/net/addin.dll')], sigs={'addin.dll': UNSIGNED, 'mscoree.dll': WIN},
      flag={'Office add-in: Net.Connect': 'High'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in written in .NET: an assembly .NET downloads', 'variation',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Excel\\Addins\\Net.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Net.Connect\\CLSID', S('', G2)),
       com(G2, 'mscoree.dll', CodeBase='http://203.0.113.7/addin.dll')], sigs={'mscoree.dll': WIN},
      flag={'Office add-in: Net.Connect': 'Medium'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in written in .NET: an assembly on a share', 'variation',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Excel\\Addins\\Net.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Net.Connect\\CLSID', S('', G2)),
       com(G2, 'mscoree.dll', CodeBase='file://203.0.113.7/pub/addin.dll')], sigs={'mscoree.dll': WIN},
      flag={'Office add-in: Net.Connect': 'Medium'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in written in .NET: a signed assembly in a folder with a space', 'negative',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Excel\\Addins\\Net.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Net.Connect\\CLSID', S('', G2)),
       com(G2, 'mscoree.dll', CodeBase='file:///C:/Program%20Files/Vendor/addin.dll')], sigs={'addin.dll': tp('Vendor GmbH'), 'mscoree.dll': WIN},
      quiet=['Office add-in: Net.Connect'])
world('Office add-in for every user: a harmless class of one user in front of it', 'variation',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Outlook\\Addins\\Upd.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Upd.Connect\\CLSID', S('', G1)),
       com(G1, 'C:\\ProgramData\\x\\addin.dll'), com(G1, 'C:\\Windows\\System32\\shell32.dll', root=CLS_U)], sigs={'addin.dll': UNSIGNED, 'shell32.dll': WIN},
      flag={'Office add-in: Upd.Connect': 'High'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in for every user: its name leads one user to another class', 'variation',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Outlook\\Addins\\Good.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Good.Connect\\CLSID', S('', G3)),
       com(G3, 'C:\\Program Files\\Vendor\\wordaddin.dll'), K(CLS_U + 'Good.Connect\\CLSID', S('', G1)), com(G1, 'C:\\Users\\alice\\AppData\\Roaming\\addin.dll', root=CLS_U)],
      sigs={'addin.dll': UNSIGNED, 'wordaddin.dll': tp('Vendor GmbH')},
      flag={'Office add-in: Good.Connect': 'High'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in signed with a certificate this PC does not trust', 'variation',
      [K('HKCU\\Software\\Microsoft\\Office\\Outlook\\Addins\\Upd.Connect', S('LoadBehavior', 3, 'DWord')), K(CLS_U + 'Upd.Connect\\CLSID', S('', G1)),
       com(G1, 'C:\\Program Files\\x\\addin.dll', root=CLS_U)], sigs={'addin.dll': ['Untrusted', 'Microsoft Corporation', 'Microsoft Corporation']},
      flag={'Office add-in: Upd.Connect': 'Medium'}, of='Office add-in: an unsigned DLL in the roaming profile')
world('Office add-in of a signed product, and one whose class Windows cannot see', 'negative',
      [K('HKLM\\SOFTWARE\\Microsoft\\Office\\Word\\Addins\\Vendor.WordAddin', S('LoadBehavior', 3, 'DWord')), K(CLS_M + 'Vendor.WordAddin\\CLSID', S('', G3)),
       com(G3, 'C:\\Program Files\\Vendor\\wordaddin.dll'), K('HKLM\\SOFTWARE\\Microsoft\\Office\\Word\\Addins\\OneNote.WordAddinTakeNotesService', S('LoadBehavior', 3, 'DWord'))],
      sigs={'wordaddin.dll': tp('Vendor GmbH')}, quiet=['Office add-in: Vendor.WordAddin'])
MSTSC = 'HKCU\\Software\\Microsoft\\Terminal Server Client\\Default'
world('Remote Desktop client add-in: an unsigned DLL', 'positive', [K(MSTSC + '\\AddIns\\vc', S('Name', 'C:\\Users\\alice\\AppData\\Local\\vc.dll'))], sigs={'vc.dll': UNSIGNED},
      flag={'Remote Desktop client add-in: vc': 'High'}, src='the documented virtual channel add-in registration')
world('Remote Desktop client: the list of recent servers', 'negative', [K(MSTSC, S('MRU0', 'server01'))])

# --- 1.21.0: Windows 11 (docs/REVIEW.md, 1.21.0; stock values read on Windows 11 Enterprise 24H2)
PKG = 'Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe'
world('packaged app debugger: a program in a public folder', 'positive', [K('HKCU\\' + CV + '\\PackagedAppXDebug\\' + PKG, S('', 'C:\\Users\\Public\\dbg.exe -p %1'))],
      flag={'Packaged app debugger: ' + PKG: 'High'}, src='dissect appxdebugkeys; IPackageDebugSettings::EnableDebugging')
world('packaged app debugger: the key without a command', 'negative', [K('HKCU\\' + CV + '\\PackagedAppXDebug\\' + PKG)])
ACT = 'HKCU\\Software\\Classes\\ActivatableClasses\\Package\\' + PKG
world('packaged app debugger for one application', 'positive', [K(ACT + '\\DebugInformation\\App', S('DebugPath', 'C:\\Users\\alice\\AppData\\Local\\d.exe'))],
      flag={'Packaged app debugger (activation): ' + PKG + '\\DebugInformation\\App': 'High'}, src='dissect appxdebugkeys')
world('activatable classes of a package without debugger', 'negative',
      [K(ACT + '\\ActivatableClassId\\App.AppX1', S('ActivationType', 0, 'DWord')), K(ACT + '\\Server\\App.AppX1', S('DebugPath', 'C:\\x.exe'), S('ExePath', 'C:\\Program Files\\WindowsApps\\' + PKG + '\\Calculator.exe'))])
APPX = 'HKCU\\Software\\Classes\\AppXypsaf9f1qserqevf0sws76dx4k9a5206'
world('packaged app class: open command replaced by a program in a public folder', 'positive',
      [K(APPX, S('', 'Feedback Hub')), K(APPX + '\\Shell\\open\\command', S('', 'C:\\Users\\Public\\fb.exe'))],
      flag={'Packaged app open command: AppXypsaf9f1qserqevf0sws76dx4k9a5206\\Shell\\open\\command': 'High'}, src='Sigma registry_event_narrator_feedback_persistance')
world('packaged app class: open command through cmd (WSReset)', 'variation',
      [K('HKCU\\Software\\Classes\\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\\Shell\\open\\command', S('', 'cmd.exe /c start C:\\Users\\Public\\u.exe'), S('DelegateExecute', ''))],
      sigs={'cmd.exe': WIN}, flag={'Packaged app open command: AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\\Shell\\open\\command': 'High'}, of='packaged app class: open command replaced by a program in a public folder')
world('packaged app classes as Windows 11 24H2 has them', 'negative',
      [K('HKCU\\Software\\Classes\\AppX00cxna6tr6vpyz6mbhxgnf0gkenmd6s5', S('', 'Copilot')),
       K('HKCU\\Software\\Classes\\AppX00cxna6tr6vpyz6mbhxgnf0gkenmd6s5\\Shell\\open\\command', S('DelegateExecute', '{4ED3A719-CEA8-4BD9-910D-E252F997AFC2}')),
       K('HKCU\\Software\\Classes\\AppX0b9ewq5xk9t9kzqzv8m1hd0prq09f1ct\\Shell\\open\\command',
         S('', '"C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_1.27.350.0_x64__8wekyb3d8bbwe\\winget.exe" configure "%1" --wait')),
       K('HKCU\\Software\\Classes\\AppX1ae8xbh6j0dz4m4hzynv0sr0gtb7fdyd\\Shell\\open\\command', S('', '"C:\\Windows\\SystemApps\\Microsoft.Windows.Search_cw5n1h2txyewy\\SearchApp.exe"'))])
world('packaged app class: a WindowsApps path that climbs out', 'variation',
      [K('HKCU\\Software\\Classes\\AppX0b9ewq5xk9t9kzqzv8m1hd0prq09f1ct\\Shell\\open\\command', S('', '"C:\\Program Files\\WindowsApps\\..\\..\\Users\\Public\\x.exe"'))],
      flag={'Packaged app open command: AppX0b9ewq5xk9t9kzqzv8m1hd0prq09f1ct\\Shell\\open\\command': 'High'}, of='packaged app class: open command replaced by a program in a public folder')
LXSS = 'HKLM\\' + CV + '\\Lxss\\MSI'
world('WSL install location moved to a public folder', 'positive', [K(LXSS, S('InstallLocation', 'C:\\Users\\Public\\wsl\\'))],
      flag={'WSL install location': 'High'}, src='Sigma registry_set_wsl_installlocation_registry_key_modification')
world('WSL install location as WSL writes it', 'negative', [K(LXSS, S('InstallLocation', 'C:\\Program Files\\WSL\\'), S('Version', '2.6.1.0'))])
world('WSL install location in its Store package or through a variable', 'negative',
      [K(LXSS, S('InstallLocation', '%ProgramFiles%\\WSL', 'ExpandString'))])
world('WSL install location: the Store package folder', 'negative',
      [K(LXSS, S('InstallLocation', 'C:\\Program Files\\WindowsApps\\MicrosoftCorporationII.WindowsSubsystemForLinux_2.6.1.0_x64__8wekyb3d8bbwe'))])
WSLPLUG = 'HKLM\\' + CV + '\\Lxss\\Plugins'
world('WSL plugin: an unsigned DLL in a public folder', 'positive', [K(WSLPLUG, S('Contoso', 'C:\\Users\\Public\\wslplug.dll'))],
      sigs={'wslplug.dll': UNSIGNED}, flag={'WSL plugin: Contoso': 'High'}, src='Microsoft Learn, WSL plugins (the service loads them as LocalSystem)')
world('WSL plugin: the key as WSL creates it, empty', 'negative', [K(WSLPLUG)], src='Windows 11 26H2 (26300.10251) with WSL from the Store')
world('WSL plugin: a signed plugin in Program Files', 'negative', [K(WSLPLUG, S('DefenderPlugin', 'C:\\Program Files\\Windows Defender Advanced Threat Protection\\wslplugin.dll'))],
      sigs={'wslplugin.dll': MS}, quiet=['WSL plugin: DefenderPlugin'])
ATS = 'HKLM\\' + NTCV + '\\Accessibility\\ATs'
world('assistive technology: an unsigned program', 'positive', [K(ATS + '\\Contoso_Reader_v1', S('StartExe', 'C:\\ProgramData\\reader\\reader.exe'), S('ATExe', 'reader.exe'))],
      sigs={'reader.exe': UNSIGNED}, flag={'Assistive technology: Contoso_Reader_v1': 'High'}, src='Microsoft Learn, Assistive Technology registration; ATT&CK T1546.008')
world('assistive technologies as Windows 11 24H2 registers them', 'negative',
      [K(ATS + '\\Narrator', S('StartExe', '%SystemRoot%\\System32\\Narrator.exe', 'ExpandString')), K(ATS + '\\animations', S('StartExe', '13')),
       K(ATS + '\\cursorscheme', S('StartExe', '')), K(ATS + '\\SpeechReco', S('StartExe', '%SystemRoot%\\speech\\common\\sapisvr.exe', 'ExpandString'))],
      sigs={'narrator.exe': WIN, 'sapisvr.exe': WIN})
# Read on Windows 11 26H2 (26300.10251): Screen Tint is registered with a bare name that no file carries;
# AtBroker.exe lists it among the assistive technologies it starts itself.
world('assistive technology Screen Tint as Windows 11 26H2 registers it', 'negative',
      [K(ATS + '\\ScreenTint', S('ApplicationName', 'Screen Tint'), S('StartExe', 'screentint'), S('SimpleProfile', 'screentint'), S('CopySettingsToLockedDesktop', 1, 'DWord'))],
      src='Windows 11 26H2 (26300.10251), read on a stock upgrade; the name in AtBroker.exe')
world('assistive technology: the Screen Tint name under another subkey', 'positive',
      [K(ATS + '\\Contoso_Tint', S('StartExe', 'screentint'))],
      flag={'Assistive technology: Contoso_Tint': 'High'}, src='Windows stores this name for ScreenTint only')
world('assistive technology: Screen Tint pointed at a program in ProgramData', 'positive',
      [K(ATS + '\\ScreenTint', S('StartExe', 'C:\\ProgramData\\tint\\screentint.exe'))],
      sigs={'screentint.exe': UNSIGNED}, flag={'Assistive technology: ScreenTint': 'High'}, src='ATT&CK T1546.008')
world('assistive technology of a signed product', 'review', [K(ATS + '\\Vendor_ScreenReader_v2', S('StartExe', 'C:\\Program Files\\Vendor\\sr.exe'))],
      sigs={'sr.exe': tp('Vendor Access Ltd')}, flag={'Assistive technology: Vendor_ScreenReader_v2': 'High'})
PROV = 'HKLM\\SOFTWARE\\Microsoft\\Provisioning\\Commands'
world('provisioning command three levels down, as LOLBAS shows it', 'positive', [K(PROV + '\\LOLBin\\dummy1', S('altitude', 1, 'DWord')), K(PROV + '\\LOLBin\\dummy1\\dummy2', S('Commandline', 'calc.exe'))],
      flag={'Provisioning command: LOLBin\\dummy1\\dummy2': 'High'}, src='LOLBAS Provlaunch')
world('provisioning command one level down', 'variation', [K(PROV + '\\Pkg', S('CommandLine', 'C:\\Users\\Public\\p.exe'))],
      flag={'Provisioning command: Pkg': 'High'}, of='provisioning command three levels down, as LOLBAS shows it')
world('provisioning commands: the key left empty', 'negative', [K(PROV + '\\Pkg\\Step1\\Sub', S('altitude', 1, 'DWord'))])
world('WebView2 browser folder set for every program of the user', 'positive', [K(HKCU_ENV, S('WEBVIEW2_BROWSER_EXECUTABLE_FOLDER', 'C:\\Users\\Public\\wv'))],
      flag={'WebView2 browser folder': 'Medium'}, src='Microsoft Learn, WebView2 policies (BrowserExecutableFolder)')
world('WebView2 browser switches for the whole PC', 'positive', [K(HKLM_ENV, S('WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS', '--remote-debugging-port=9222'))],
      flag={'WebView2 browser arguments': 'Medium'}, src='INFERENCE')
WV2 = 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2\\BrowserExecutableFolder'
world('WebView2 browser folder policy for every app', 'positive', [K(WV2, S('*', 'C:\\Users\\Public\\wv'))],
      flag={'WebView2 browser folder policy: *': 'Medium'}, src='Microsoft Learn, WebView2 policies')
SYSA = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\'
world('Sysmon driver moved off its altitude', 'positive', [K(SYSA + 'SysmonDrv\\Instances\\Sysmon Instance', S('Altitude', '385200'), S('Flags', 0, 'DWord'))],
      flag={'Sysmon driver altitude: SysmonDrv\\Instances\\Sysmon Instance': 'High'}, src='Shhmon; Sigma registry_set_change_sysmon_driver_altitude')
world('Sysmon driver installed under a name of its own and moved', 'variation', [K(SYSA + 'SysMonX\\Instances\\Sysmon Instance', S('Altitude', '1'))],
      flag={'Sysmon driver altitude: SysMonX\\Instances\\Sysmon Instance': 'High'}, of='Sysmon driver moved off its altitude')
world('Sysmon driver at its altitude, and another minifilter', 'negative',
      [K(SYSA + 'SysmonDrv\\Instances\\Sysmon Instance', S('Altitude', '385201')), K(SYSA + 'WdFilter', S('Altitude', '328010')),
       K(SYSA + 'WdFilter\\Instances\\WdFilter Instance', S('Altitude', '328010'))])
CI = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI'
world('memory integrity told to block the driver of a security product', 'positive', [K(CI, S('HVCIDisallowedImages', ['WdBoot.sys', 'sysmondrv.sys'], 'MultiString'))],
      flag={'Drivers blocked by memory integrity: WdBoot.sys': 'High', 'Drivers blocked by memory integrity: sysmondrv.sys': 'High'}, src='Yarden Shafir, OffensiveCon 2023')
world('memory integrity block list in a subkey of CI', 'variation', [K(CI + '\\Policy', S('HVCIDisallowedImages', 'edrsensor.sys'))],
      flag={'Drivers blocked by memory integrity: Policy: edrsensor.sys': 'High'}, of='memory integrity told to block the driver of a security product')
world('code integrity keys as Windows 11 24H2 has them', 'negative',
      [K(CI + '\\Config', S('VulnerableDriverBlocklistEnable', 1, 'DWord')), K(CI + '\\Policy', S('VerifiedAndReputablePolicyState', 0, 'DWord')), K(CI + '\\Protected')])

# Every case that has no task tree of its own gets the ordinary one, so the tasks collector has something to read.
for _w in WORLDS:
    if not any(k['key'].lower().startswith(TREE.lower()) for k in _w['reg']) and not _w.get('notree') and 'PERS-TASKS' not in _w.get('errors', []):
        _w['reg'] = _w['reg'] + STOCK_TREE


# ------------------------------------------------------------------ judging a case against its label
def judge(w, items, errors):
    """Problems of one case: what the collectors produced against the hand-written label."""
    out = []
    flagged = {}
    quiet = []
    for it in items:
        mine = [f for f in it['Findings'] if f != 'RA-RMM']
        if mine:
            flagged.setdefault(it['Name'], []).append(it)
        else:
            quiet.append(it['Name'])
    if w.get('bulk'):
        n = sum(len(v) for v in flagged.values())
        if n != w['count']:
            out.append('%d items flagged, the label says %d' % (n, w['count']))
    else:
        for name, sev in w['flag'].items():
            got = flagged.get(name)
            if not got:
                out.append('%r is not flagged (label: %s)' % (name, sev))
                continue
            if len(got) != w.get('count', 1):
                out.append('%r is flagged %d times, the label says %d' % (name, len(got), w.get('count', 1)))
            for it in got:
                if it['Severity'] != sev:
                    out.append('%r is %s, the label says %s' % (name, it['Severity'], sev))
                want_check = w.get('check', 'PERS-ASEP')
                if it['Findings'] != [want_check]:
                    out.append('%r is reported under %s, the label says %s' % (name, it['Findings'], want_check))
                want_cls = w.get('pathClass', {}).get(name)
                if want_cls and it['PathClass'] != want_cls:
                    out.append('%r has path class %s, the label says %s' % (name, it['PathClass'], want_cls))
        for name in flagged:
            if name not in w['flag']:
                out.append('%r is flagged %s and the label does not flag it' % (name, flagged[name][0]['Severity']))
        if sorted(quiet) != sorted(w['quiet']):
            out.append('listed without a flag: %s; the label says %s' % (sorted(quiet), sorted(w['quiet'])))
    if sorted(errors) != sorted(w.get('errors', [])):
        out.append('inventory errors for %s; the label says %s' % (sorted(errors), sorted(w.get('errors', []))))
    return out


def check_items(w, items):
    """S3 and S4 for the items of one case."""
    feeds = {'PERS-ASEP', 'PERS-WINLOGON', 'PERS-TASKS', 'RA-RMM'}
    by_label = sorted(ASEP, key=lambda a: -len(a['label']))
    for it in items:
        for f in it['Findings']:
            if f not in feeds:
                problem('S4', '%s: %r is reported under %s' % (w['label'], it['Name'], f))
        if it['Kind'] != 'Persistence':
            continue
        entry = next(a for a in by_label if it['Name'] == a['label'] or it['Name'].startswith(a['label'] + ': '))
        labels = [a['Label'] for a in it['Actions']]
        if entry['act'] == 'remove' and labels != ['Remove value']:
            problem('S3', '%s: %r offers %s, its row says remove' % (w['label'], it['Name'], labels))
        if entry['act'] == 'reset' and labels != ['Reset to the default folder']:
            problem('S3', '%s: %r offers %s, its row says reset' % (w['label'], it['Name'], labels))
        if entry['act'] == 'none' and (labels or it['Detail'] != entry['note']):
            problem('S3', '%s: %r offers %s with detail %r; its row has no action and a note' % (w['label'], it['Name'], labels, it['Detail'][:40]))
        for a in it['Actions']:
            if not tr.inv_allowed(a['Path'], a['Name']):
                problem('S3', '%s: %r would change %s [%s], which the journal allowlist refuses' % (w['label'], it['Name'], a['Path'], a['Name']))
            if a['CheckId'] != entry['check']:
                problem('S3', '%s: the action of %r is recorded under %s' % (w['label'], it['Name'], a['CheckId']))
        if [f for f in it['Findings'] if f != 'RA-RMM'] not in ([], [entry['check']]):
            problem('S4', '%s: %r is reported under %s, its row says %s' % (w['label'], it['Name'], it['Findings'], entry['check']))


def run_corpus(opts=None, collect=None):
    """Runs every case; returns the labels of the cases that do not get their labelled verdict."""
    failed = []
    for w in WORLDS:
        items, errors = run_world(w, opts)
        bad = judge(w, items, errors)
        if bad:
            failed.append((w['label'], bad))
        if collect is not None:
            collect(w, items, errors)
    return failed


def wrong_variants():
    """S6: each wrong rule must be told from the right one by at least one case."""
    def v_no_score(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):       # W1: a signed target is trusted whatever it runs
        return verdict(entry, origin, 0, path_class, writable, has_target, po, pc)

    def v_no_payload(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):     # W2: what a script host loads is not looked at
        return verdict(entry, origin, score, path_class, writable, has_target)

    def v_no_writable(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):    # W3: where the target lies does not raise the severity
        return verdict(entry, origin, score, path_class, False, has_target, po, pc)

    def v_windows_any(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):    # W4: "windows" accepts any valid signature
        e = dict(entry, trust='signed') if entry['trust'] == 'windows' else entry
        return verdict(e, origin, score, path_class, writable, has_target, po, pc)

    def v_no_signed_sev(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):  # W5: a signed profiler or provider is not reported
        e = {k: v for k, v in entry.items() if k != 'sevSigned'}
        return verdict(e, origin, score, path_class, writable, has_target, po, pc)

    def v_clsid_flag(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):     # W6: an unregistered class id is flagged
        return verdict(entry, origin, score, path_class, writable, True, po, pc)

    def v_stale_never(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):    # W7: a missing file is never expected
        return verdict(entry, origin if origin != 'Missing' else 'Unsigned', score, path_class, writable, has_target, po, pc)

    def v_none_trusts(entry, origin='', score=0, path_class='', writable=False, has_target=True, po='', pc=''):    # W8: a signed target is fine in any location
        e = dict(entry, trust='signed') if entry['trust'] == 'none' else entry
        return verdict(e, origin, score, path_class, writable, has_target, po, pc)

    variants = [
        ('W1 score ignored', {'verdict': v_no_score}), ('W2 what a script host loads is not looked at', {'verdict': v_no_payload}),
        ('W3 writable folder ignored', {'verdict': v_no_writable}), ('W4 any signature is a Windows component', {'verdict': v_windows_any}),
        ('W5 signed profiler not reported', {'verdict': v_no_signed_sev}), ('W6 unregistered class flagged', {'verdict': v_clsid_flag}),
        ('W7 missing file never expected', {'verdict': v_stale_never}), ('W8 signed is fine anywhere', {'verdict': v_none_trusts}),
        ('W9 value names matched by case', {'case_sensitive_names': True}), ('W10 Depend not read', {'no_deep': True}),
        ('W11 a folder without Id is a task', {'folders_are_tasks': True}),
        ('W14 a bare name in a system list is an unknown file', {'no_bare': True}), ('W15 what ships with Windows is listed', {'no_hide': True}),
        ('W16 a list is judged by its first element', {'no_each': True}), ('W17 a signed file in the user profile counts against it', {'no_anywhere': True}),
        ('W18 a handler is named by its key only', {'keyor_name_only': True}), ('W19 a script component is a Windows DLL', {'no_scriptlet': True}),
        ('W20 a bare name in a key of the user is taken for the system folder', {'bare_any_hive': True}),
        ('W21 what Windows stores without a program is listed', {'no_stock': True}),
        ('W22 what Windows stores in one subkey is accepted in any', {'stock_any_key': True}),
        ('W23 the DLL a function name belongs to is not looked at (Windows 11 24H2 telemetry)', {'no_dll_value': True}),
        ('W24 a tree is read one level down only', {'tree_one_level': True}), ('W25 a tree is read without its own key', {'tree_no_root': True}),
        ('W26 the key itself is read beside its deep key', {'no_deep_only': True}), ('W27 the middle key of three levels is not walked', {'no_mid': True}),
        ('W28 every subkey is read, whatever its name', {'no_only_sub': True}), ('W29 the class of one user hides the computer\'s', {'user_class_first': True}),
        ('W30 a list is read up to its 64th name', {'list_limit': 64}),
    ]
    caught = 0
    for name, opts in variants:
        failed = run_corpus(opts)
        if failed:
            caught += 1
        else:
            problem('S6', 'wrong variant not caught by any case: ' + name)
    # W12: the defaults are not recognised (normalRe and normalRawRe dropped)
    saved = copy.deepcopy(ASEP)
    try:
        for a in ASEP:
            a.pop('normalRe', None)
            a.pop('normalRawRe', None)
        failed = run_corpus()
    finally:
        ASEP[:] = saved
        ENTRY.clear()
        ENTRY.update({a['id']: a for a in ASEP})
    if failed:
        caught += 1
    else:
        problem('S6', 'wrong variant not caught by any case: W12 defaults not recognised')
    # W13: only the expanded default is recognised (normalRawRe dropped)
    saved = copy.deepcopy(ASEP)
    try:
        for a in ASEP:
            a.pop('normalRawRe', None)
        failed = run_corpus()
    finally:
        ASEP[:] = saved
        ENTRY.clear()
        ENTRY.update({a['id']: a for a in ASEP})
    if failed:
        caught += 1
    else:
        problem('S6', 'wrong variant not caught by any case: W13 stored default not recognised')
    return caught, len(variants) + 2


def item_record(it):
    """What tests/Watched.Tests.ps1 compares, field for field, with what the real collectors produce."""
    return {'Kind': it['Kind'], 'Name': it['Name'], 'Location': it['Location'], 'Command': it['Command'], 'State': it['State'], 'Score': it['Score'],
            'Severity': it['Severity'], 'FindingText': ', '.join(it['Findings']), 'ActionText': ' | '.join(a['Label'] for a in it['Actions']),
            'Origin': it['Origin'], 'PathClass': it['PathClass'], 'NonDefault': it['NonDefault'],
            'Action': ([{'Path': a['Path'], 'Name': a['Name'], 'Exists': a['Exists'], 'Data': a['Data'], 'CheckId': a['CheckId']} for a in it['Actions']] or [None])[0]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--corpus', action='store_true')
    args = ap.parse_args()

    # S5
    for a in ASEP:
        if tr.rmm_match(a['label'] + ': sample') is not None:
            problem('S5', 'the label %r matches a remote-access rule' % a['label'])

    records = []
    flagged_rows, quiet_rows = set(), set()
    by_label = sorted(ASEP, key=lambda a: -len(a['label']))

    def collect(w, items, errors):
        check_items(w, items)
        for it in items:
            if it['Kind'] != 'Persistence':
                continue
            entry = next(a for a in by_label if it['Name'] == a['label'] or it['Name'].startswith(a['label'] + ': '))
            (flagged_rows if [f for f in it['Findings'] if f != 'RA-RMM'] else quiet_rows).add(entry['id'])
        if w.get('pyOnly'):
            return
        rec = {'label': w['label'], 'cls': w['cls'], 'src': w.get('src', ''), 'admin': w.get('admin', True), 'reg': [] if w.get('gen') else w['reg'],
               'sigs': {k.lower(): (v if isinstance(v, list) else [v, '', '']) for k, v in w.get('sigs', {}).items()},
               'tasks': [[k, v] for k, v in w.get('tasks', {}).items()], 'errors': sorted(errors)}
        if w.get('gen'):
            rec['gen'] = w['gen']
            rec['count'] = len(items)
            rec['items'] = []
            rec['regExtra'] = w['reg']
        else:
            rec['items'] = [item_record(it) for it in items]
        records.append(rec)

    for b in check_parsers():
        problem('S7', b)

    failed = run_corpus(collect=collect)
    for label, bad in failed:
        cls = next(w['cls'] for w in WORLDS if w['label'] == label)
        for b in bad:
            problem('S1', '[%s] %s: %s' % (cls, label, b))

    # S2: a case that flags and a case that does not, for every row. A row whose location is empty on a stock
    # Windows has its "does not flag" case in a world where the location is empty, so it never shows in quiet_rows:
    # those rows are counted by the negatives that name them.
    for a in ASEP:
        if a['id'] not in flagged_rows:
            problem('S2', 'no case flags the row ' + a['id'])
    names = {w['label'] for w in WORLDS}
    for w in WORLDS:
        if w.get('of') and w['of'] not in names:
            problem('S1', 'variation %r names a case that does not exist: %r' % (w['label'], w['of']))
    labels = [w['label'] for w in WORLDS]
    if len(set(labels)) != len(labels):
        problem('S1', 'two cases share a label')

    caught, total = wrong_variants()

    counts = {}
    for w in WORLDS:
        counts[w['cls']] = counts.get(w['cls'], 0) + 1
    n_items = sum(len(r['items']) or r.get('count', 0) for r in records)
    print('watched startup locations: %d rows, %d cases (%s), %d items; %d of %d wrong variants caught; rows with a flagged case %d of %d' % (
        len(ASEP), len(WORLDS), ', '.join('%d %s' % (counts[k], k) for k in ('positive', 'negative', 'review', 'variation', 'gap') if k in counts),
        n_items, caught, total, len(flagged_rows), len(ASEP)))
    if PROBLEMS:
        for p in PROBLEMS[:60]:
            print('  ' + p)
        if len(PROBLEMS) > 60:
            print('  ... and %d more' % (len(PROBLEMS) - 60))
        print('asep harness: %d problem(s)' % len(PROBLEMS))
        return 1
    if args.corpus:
        path = HERE / 'asep_corpus.json'
        doc = {'about': 'Written by tests/asep_harness.py --corpus. Each case is a small registry with the signatures of the files it names and the '
                        'items the Python port of the collectors produced for it; the label of each case was written by hand and the port agrees '
                        'with it. tests/Watched.Tests.ps1 replays the cases against the real collectors.',
               'limit': LIMIT, 'cases': records,
               'programs': [{'cmd': c, 'expect': e} for c, e in PROGRAM_CASES],
               'payloads': [{'program': p, 'cmd': c, 'expect': e} for p, c, e in PAYLOAD_LINES]}
        text = json.dumps(doc, indent=1, ensure_ascii=True) + '\n'
        path.write_bytes(text.encode('ascii'))
        print('wrote %s: %d cases, %d bytes' % (path.name, len(records), len(text)))
    print('asep harness: 0 problems')
    return 0


if __name__ == '__main__':
    sys.exit(main())
