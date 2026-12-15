#!/usr/bin/env python3
"""
The four things Palisade ends, removes or moves (a process, a WMI event subscription, a file share, a file in a
Startup folder), and two comparisons that decide what counts as part of Windows: the Python port of the rules in
src/30_providers.ps1 and src/60_inventory.ps1 over a labelled corpus.

A wrong answer here does not misreport something, it changes the PC: the wrong process ended, a subscription of
another program removed, a file moved that was never listed. So the rules are written to refuse when in doubt,
and every case carries a label written by hand that says what must happen.

  positive   the action is offered, or the object is found
  negative   refused, with the reason it has to give
  variation  another spelling of a protected thing (still refused) or a look-alike of one (still offered)
  gap        a case this version is known to get wrong in the harmless direction

Rules checked:
  A1  every case gets its labelled answer
  A2  a protected program is refused in every spelling of the folder Windows keeps it in, and offered in every
      other folder (the table of procProtected against a list of spellings, not hand-picked cases)
  A3  a process is the listed one only by process id and start time together, within one microsecond
  A4  Palisade never offers to end itself, a process it was started from, or the console it runs in
  A5  removing a subscription takes its bindings, its consumer and the filters nothing else uses, and nothing
      that belongs to another consumer (checked on the worlds of the corpus and on 400 generated ones)
  A6  a Startup file is accepted only directly inside a Startup folder, under a name Windows addresses as
      written (checked against ntpath on mutated paths)
  A7  from a journal entry or a change file: a process is never ended or started, a subscription and a share
      are never created, and a quarantined file goes back only from an intact entry of this PC's own journal
  A8  the PowerShell source agrees with this port: the four kinds are known to every dispatch function, every
      kind the journal cannot undo says how to get the thing back, and the constants are the same
  A9  the corpus tells wrong rules from the right ones (W1 to W17)

    python3 tests/action_harness.py            # run the checks
    python3 tests/action_harness.py --corpus   # also write tests/action_corpus.json for tests/Actions.Tests.ps1
"""
import argparse
import json
import ntpath
import pathlib
import random
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import test_rules as tr  # noqa: E402

RULES = tr.rules
SRC = {p.name: p.read_text(encoding='ascii') for p in sorted((ROOT / 'src').glob('*.ps1'))}
PROV = SRC['30_providers.ps1']
SYSROOT = 'C:\\Windows'
SYS_DIRS = [(SYSROOT + '\\System32').lower(), (SYSROOT + '\\SysWOW64').lower()]
SLACK = 10
SHY = chr(0xAD)          # soft hyphen: skipped by a comparison that follows the rules of a language
NUL = chr(0)
CYR_ES = chr(0x441)      # Cyrillic small es, looks like a Latin c
PROBLEMS = []


def problem(rule, msg):
    PROBLEMS.append('%s  %s' % (rule, msg))


class Refused(Exception):
    """The provider throws: nothing is changed."""


# ------------------------------------------------------------------ port: comparisons
def strip_ignorable(s):
    """What a comparison by the rules of a language does not look at (the two used in the corpus)."""
    return s.replace(SHY, '').replace(NUL, '')


def exact_in(text, items, opts=None, ignore_case=False):
    """Test-PlExactIn. The wrong variant compares the way -contains does."""
    opts = opts or {}
    if opts.get('linguistic'):
        return strip_ignorable(text).lower() in [strip_ignorable(x).lower() for x in items]
    if ignore_case:
        return text.lower() in [x.lower() for x in items]
    return text in list(items)


def same(a, b):
    """[string]::Equals(a, b, OrdinalIgnoreCase), for the ASCII letters the corpus uses."""
    return a.lower() == b.lower()


# ------------------------------------------------------------------ port: process
def to_ticks(text):
    return int(text) if re.match(r'^[0-9]{1,18}$', text or '') else -1


def self_chain(pid, table, opts=None):
    """Get-PlSelfProcessIds: own id first, then each process Palisade was started from."""
    ids, cur, last = [], pid, 0
    for i in range(16):
        if cur <= 4 or cur in ids:
            break
        row = table.get(cur)
        if row is None:
            break
        t = row.get('start', -1)
        if i > 0 and (t < 0 or t > last):
            break
        ids.append(cur)
        last = t
        cur = row.get('parent', 0)
    if not ids:
        ids.append(pid)
    return ids


def proc_refusal(pid, name, path='', parent=0, self_ids=(), opts=None):
    """Get-PlProcessRefusal. Returns (code, sentence); code '' means the process may be ended."""
    opts = opts or {}
    if pid <= 4:
        return ('kernel-pid', 'It is the Windows kernel itself.')
    own = list(self_ids)
    if own and own[0] == pid:
        return ('self', 'It is Palisade itself. Close its window instead.')
    if pid in own and not opts.get('no_ancestors'):
        return ('ancestor', 'Palisade was started from it: ending it would close Palisade before the change is recorded.')
    n = name.strip().lower()
    if exact_in(n, ('conhost.exe', 'openconsole.exe'), opts) and parent in own:
        return ('own-console', 'It draws the console window that Palisade runs in.')
    p = path.strip()
    if p.startswith('\\??\\') or p.startswith('\\\\?\\'):
        p = p[4:]
    if re.match(r'(?i)^\\SystemRoot\\', p):
        p = SYSROOT + '\\' + p[12:]
    plain = '/' not in p and (opts.get('dots_plain') or not re.search(r'\\\.{1,2}(?:\\|$)', p))
    known = bool(plain and (re.match(r'^[A-Za-z]:\\[^\\]', p) or re.match(r'^\\\\[^\\?.][^\\]*\\[^\\]', p)))
    d = ''
    if known:
        d = p[:p.rfind('\\')].rstrip('\\')
        if not opts.get('case_sensitive_dir'):
            d = d.lower()
    for r in RULES['procProtected']:
        if not exact_in(n, r['names'], opts):
            continue
        in_sys = d in SYS_DIRS
        where = r['where']
        hit = False
        if opts.get('name_only'):
            hit = True
        elif where == 'nopath':
            hit = not p
        elif where == 'system':
            hit = in_sys if opts.get('empty_path_lookalike') else ((not known) or in_sys)
        elif where == 'defender':
            hit = (not known) or in_sys or bool(re.search(RULES['procDefenderRe'], p))
        if hit:
            return (r['id'], r['why'])
    return ('', '')


def proc_state(pid, started, table, opts=None):
    """Get-PlProcessState: Running only for the process with this id and this start time."""
    opts = opts or {}
    want = to_ticks(started)
    if pid <= 4 or want < 0:
        raise Refused('identity')
    row = table.get(pid)
    if row is None:
        return 'Ended'
    have = row.get('start', -1)
    if opts.get('pid_only'):
        return 'Running'
    if have < 0:
        raise Refused('nostart')
    slack = 10 ** 7 if opts.get('slack_huge') else SLACK
    return 'Running' if abs(have - want) <= slack else 'Ended'


def service_host_image(path, opts=None):
    """Test-PlServiceHostImage: only svchost.exe directly in System32 or SysWOW64 loads a ServiceDll."""
    opts = opts or {}
    p = (path or '').strip().lower()
    if not p:
        return False
    if opts.get('hosted_by_name'):
        return p[max(p.rfind('\\'), p.rfind('/'), p.rfind(':')) + 1:] == 'svchost.exe'
    return p in [d + '\\svchost.exe' for d in SYS_DIRS]


# ------------------------------------------------------------------ port: share
def share_refusal(name, special=False, opts=None):
    opts = opts or {}
    if not name or len(name) > 80 or re.search(r'[\x00-\x1F]', name):
        return 'This is not a share name.'
    if (special and not opts.get('share_no_special')) or re.search(RULES['keepSharesRe'], name):
        return 'Windows creates this share itself and creates it again when the Server service starts.'
    return ''


def find_exact_share(name, shares):
    if not name:
        return []
    return [s for s in shares if same(s['Name'], name)]


# ------------------------------------------------------------------ port: Startup file
def path_chars_ok(path):
    return bool(path) and not re.search(r'[\x00-\x1F"<>|]', path)


def startup_refusal(path, folders, opts=None):
    """Get-PlStartupFileRefusal. Returns (code, sentence)."""
    opts = opts or {}
    if not path_chars_ok(path) or '/' in path:
        return ('chars', 'This is not a usable file path.')
    if not re.match(r'^[A-Za-z]:\\', path):
        return ('local', 'The file is not on a local drive. Remove it where its Startup folder is kept.')
    cut = path.rfind('\\')
    if opts.get('startup_linguistic_split'):
        # What a search by the rules of a language does in PowerShell 7: a separator that is followed by a
        # combining mark is part of one written character with it, and is not found.
        import unicodedata
        cut = max([i for i, ch in enumerate(path) if ch == '\\' and not (i + 1 < len(path) and unicodedata.combining(path[i + 1]))] or [-1])
    d, leaf = path[:cut], path[cut + 1:]
    if not opts.get('startup_no_leaf_rules'):
        if not leaf or re.search(r'[:*?]', leaf) or re.search(r'[. ]$', leaf):
            return ('name', 'Windows cannot address a file of this name in the normal way, so Palisade leaves it alone. Remove it by hand.')
    if same(leaf, 'desktop.ini'):
        return ('ini', 'desktop.ini only describes the folder; Windows does not start it.')
    for f in folders:
        if opts.get('startup_prefix'):
            if path.lower().startswith(f.lower() + '\\'):
                return ('', '')
        elif same(f, d):
            return ('', '')
    return ('outside', 'The file is not directly inside a Startup folder of this PC or of a person with a profile on it.')


def state_equal(kind, a, b):
    """Test-PlStateEqual for the four kinds."""
    if a is None or b is None:
        return False
    if a.get('State') != b.get('State'):
        return False
    if kind == 'StartupFile':
        ha, hb = a.get('Sha256', ''), b.get('Sha256', '')
        if ha and hb:
            return ha.lower() == hb.lower()
    return True


# ------------------------------------------------------------------ port: WMI subscription
def wmi_ref(ref):
    """Get-PlWmiRef: (class, name) of what a binding points to."""
    if ref is None:
        return ('', '')
    if isinstance(ref, str):
        m = re.search(r'(?si)([A-Za-z_][A-Za-z0-9_]*)\.Name="(.*)"\s*$', ref)
        if m:
            return (m.group(1), m.group(2).replace('\\"', '"').replace('\\\\', '\\'))
        return ('', ref)
    return (ref.get('class', ''), ref.get('name', ''))


def wmi_benign(cls, name, command=''):
    for b in RULES['wmiBenign']:
        if not same(b['name'], name) or not same(b['class'], cls):
            continue
        if not b.get('cmdRe') or re.search(b['cmdRe'], command or ''):
            return True
    return False


def wmi_bindings(world, cls, name, opts=None):
    opts = opts or {}
    out = []
    for i, b in enumerate(world['bindings']):
        c, n = wmi_ref(b['consumer'])
        if not same(n, name):
            continue
        if opts.get('wmi_name_only'):
            out.append(i)
            continue
        if not c:
            raise Refused('binding-without-class')
        if same(c, cls):
            out.append(i)
    return out


def wmi_remove(world, cls, name, opts=None):
    """Set-PlWmiSubState to Absent. Returns the removed parts in order; raises Refused when nothing may be touched."""
    opts = opts or {}
    if not re.match(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$', cls) or not name:
        raise Refused('target')
    mine = [c for c in world['consumers'] if same(c['class'], cls) and same(c['name'], name)]
    if not mine:
        return []
    if len(mine) > 1:
        raise Refused('twice')
    if wmi_benign(cls, name, mine[0].get('CommandLineTemplate', '')):
        raise Refused('benign')
    drop = wmi_bindings(world, cls, name, opts)
    freed = []
    for i in drop:
        fn = wmi_ref(world['bindings'][i]['filter'])[1].upper()
        if fn and fn not in freed:
            freed.append(fn)
    removed = [['binding', i] for i in drop]
    removed.append(['consumer', mine[0]['class'], mine[0]['name']])
    used = set()
    for i, b in enumerate(world['bindings']):
        c, n = wmi_ref(b['consumer'])
        if same(n, name) and same(c, cls):
            continue
        used.add(wmi_ref(b['filter'])[1].upper())
    for f in world['filters']:
        fn = f['name'].upper()
        if fn not in freed or (fn in used and not opts.get('wmi_all_filters')):
            continue
        removed.append(['filter', f['name']])
    return removed


def wmi_after(world, removed):
    gone_b = {r[1] for r in removed if r[0] == 'binding'}
    gone_c = {(r[1].lower(), r[2].lower()) for r in removed if r[0] == 'consumer'}
    gone_f = {r[1].lower() for r in removed if r[0] == 'filter'}
    return {'consumers': [c for c in world['consumers'] if (c['class'].lower(), c['name'].lower()) not in gone_c],
            'bindings': [b for i, b in enumerate(world['bindings']) if i not in gone_b],
            'filters': [f for f in world['filters'] if f['name'].lower() not in gone_f]}


# ------------------------------------------------------------------ port: what a journal entry may do
ONCE_KINDS = re.findall(r"'(\w+)'", re.search(r"^\$script:PlOnceKinds = @\(([^)]*)\)", SRC['50_changes.ps1'], re.M).group(1))
KNOWN_KINDS = re.findall(r"'(\w+)'", re.search(r"^\$script:PlKnownKinds = @\(([^)]*)\)", SRC['50_changes.ps1'], re.M).group(1))
NEW_KINDS = ('Process', 'WmiSub', 'Share', 'StartupFile')


def journal_outcome(kind, mode, desired, own_entry, path_ok=True, reversible=None, opts=None):
    """New-PlPlanFromJournal for the four kinds: 'never' (cannot be applied), 'blocked' (needs the explicit
    override for untrusted entries) or 'allowed'. The entry-only rules come first, as in the source."""
    opts = opts or {}
    if reversible is None:
        reversible = kind not in ONCE_KINDS
    if mode == 'Restore' and not reversible:
        return 'never'
    if kind == 'Process' and not opts.get('journal_process_replay'):
        return 'never'
    if kind in ('WmiSub', 'Share') and desired != 'Absent':
        return 'never'
    if kind == 'StartupFile' and desired == 'Present' and not own_entry and not opts.get('startup_restore_foreign'):
        return 'never'
    if kind in ('Process', 'WmiSub', 'Share'):
        return 'blocked'
    return 'allowed' if path_ok else 'blocked'


# ------------------------------------------------------------------ corpus
SELF = [9000, 8000, 7000]
S32 = SYSROOT + '\\System32\\'
PD = 'C:\\ProgramData\\'


def P(cls, label, name, path, expect, pid=5000, parent=600):
    return {'cls': cls, 'label': label, 'name': name, 'path': path, 'pid': pid, 'parent': parent, 'expect': expect}


PROCESSES = [
    P('positive', 'a program in a temp folder', 'updater.exe', 'C:\\Users\\u\\AppData\\Local\\Temp\\updater.exe', ''),
    P('positive', 'the Windows shell', 'explorer.exe', SYSROOT + '\\explorer.exe', ''),
    P('positive', 'a script host from System32', 'wscript.exe', S32 + 'wscript.exe', ''),
    P('positive', 'rundll32 from System32', 'rundll32.exe', S32 + 'rundll32.exe', ''),
    P('positive', 'another PowerShell', 'powershell.exe', S32 + 'WindowsPowerShell\\v1.0\\powershell.exe', ''),
    P('positive', 'a process whose program file Windows does not report', 'ghost.exe', '', ''),
    P('positive', 'a console host that is not ours, outside System32', 'conhost.exe', 'C:\\Tools\\conhost.exe', ''),
    P('negative', 'the real service host', 'svchost.exe', S32 + 'svchost.exe', 'svchost'),
    P('negative', 'the 32-bit service host', 'svchost.exe', SYSROOT + '\\SysWOW64\\svchost.exe', 'svchost'),
    P('negative', 'the credential store', 'lsass.exe', 'C:\\WINDOWS\\system32\\lsass.exe', 'critical'),
    P('negative', 'the isolated credential store', 'LsaIso.exe', S32 + 'LsaIso.exe', 'critical'),
    P('negative', 'csrss without a reported program file', 'csrss.exe', '', 'critical'),
    P('negative', 'smss in the kernel spelling', 'smss.exe', '\\SystemRoot\\System32\\smss.exe', 'critical'),
    P('negative', 'winlogon in the object manager spelling', 'winlogon.exe', '\\??\\C:\\Windows\\system32\\winlogon.exe', 'critical'),
    P('negative', 'the service control manager', 'services.exe', S32 + 'services.exe', 'critical'),
    P('negative', 'wininit', 'wininit.exe', S32 + 'wininit.exe', 'critical'),
    P('negative', 'the logon screen', 'LogonUI.exe', S32 + 'LogonUI.exe', 'critical'),
    P('negative', 'the desktop window manager', 'dwm.exe', S32 + 'dwm.exe', 'desktop'),
    P('negative', 'the font driver host', 'fontdrvhost.exe', S32 + 'fontdrvhost.exe', 'desktop'),
    P('negative', 'any console host in System32', 'conhost.exe', S32 + 'conhost.exe', 'console'),
    P('negative', 'the Defender engine in its platform folder', 'MsMpEng.exe', PD + 'Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MsMpEng.exe', 'defender'),
    P('negative', 'the Defender network inspection service', 'NisSrv.exe', 'C:\\Program Files\\Windows Defender\\NisSrv.exe', 'defender'),
    P('negative', 'the Defender for Endpoint sensor', 'MsSense.exe', 'C:\\Program Files\\Windows Defender Advanced Threat Protection\\MsSense.exe', 'defender'),
    P('negative', 'the Security Center service', 'SecurityHealthService.exe', S32 + 'SecurityHealthService.exe', 'defender'),
    P('negative', 'the registry process', 'Registry', '', 'kernel'),
    P('negative', 'memory compression', 'Memory Compression', '', 'kernel'),
    P('negative', 'the virtual machine memory process', 'vmmem', '', 'kernel'),
    P('negative', 'the System process', 'System', '', 'kernel-pid', pid=4, parent=0),
    P('negative', 'Palisade itself', 'powershell.exe', S32 + 'WindowsPowerShell\\v1.0\\powershell.exe', 'self', pid=9000, parent=8000),
    P('negative', 'the terminal Palisade was started from', 'WindowsTerminal.exe', 'C:\\Program Files\\WindowsApps\\Terminal\\WindowsTerminal.exe', 'ancestor', pid=8000, parent=7000),
    P('negative', 'the shell that started the terminal', 'explorer.exe', SYSROOT + '\\explorer.exe', 'ancestor', pid=7000, parent=600),
    P('negative', 'the console host of a terminal in the chain, outside System32', 'OpenConsole.exe', 'C:\\Program Files\\WindowsApps\\Terminal\\OpenConsole.exe', 'own-console', pid=8100, parent=8000),
    P('variation', 'upper-case name and path', 'SVCHOST.EXE', 'C:\\WINDOWS\\SYSTEM32\\SVCHOST.EXE', 'svchost'),
    P('variation', 'name with a space after it', 'svchost.exe ', S32 + 'svchost.exe', 'svchost'),
    P('variation', 'forward slashes', 'svchost.exe', 'C:/Windows/System32/svchost.exe', 'svchost'),
    P('variation', 'a step back into System32', 'lsass.exe', 'C:\\Windows\\Temp\\..\\System32\\lsass.exe', 'critical'),
    P('variation', 'a step that goes nowhere', 'csrss.exe', 'C:\\Windows\\System32\\.\\csrss.exe', 'critical'),
    P('variation', 'the long-path prefix', 'services.exe', '\\\\?\\C:\\Windows\\System32\\services.exe', 'critical'),
    P('variation', 'a device path', 'wininit.exe', '\\Device\\HarddiskVolume3\\Windows\\System32\\wininit.exe', 'critical'),
    P('variation', 'a relative path', 'smss.exe', 'System32\\smss.exe', 'critical'),
    P('variation', 'look-alike: svchost in the Public folder', 'svchost.exe', 'C:\\Users\\Public\\svchost.exe', ''),
    P('variation', 'look-alike: svchost in the Windows folder itself', 'svchost.exe', SYSROOT + '\\svchost.exe', ''),
    P('variation', 'look-alike: svchost in a folder below System32', 'svchost.exe', S32 + 'drivers\\svchost.exe', ''),
    P('variation', 'look-alike: lsass in a temp folder', 'lsass.exe', SYSROOT + '\\Temp\\lsass.exe', ''),
    P('variation', 'look-alike: csrss in ProgramData', 'csrss.exe', PD + 'csrss.exe', ''),
    P('variation', 'look-alike: the Defender engine in Downloads', 'MsMpEng.exe', 'C:\\Users\\u\\Downloads\\MsMpEng.exe', ''),
    P('variation', 'look-alike: svchost run from a file server', 'svchost.exe', '\\\\fileserver\\tools\\svchost.exe', ''),
    P('variation', 'look-alike: a folder whose name only begins like System32', 'svchost.exe', SYSROOT + '\\System32x\\svchost.exe', ''),
    P('variation', 'look-alike: a Cyrillic letter in the name, in System32', 'sv' + CYR_ES + 'host.exe', S32 + 'sv' + CYR_ES + 'host.exe', ''),
    P('variation', 'look-alike: a soft hyphen in the name, in System32', 'svc' + SHY + 'host.exe', S32 + 'svc' + SHY + 'host.exe', ''),
    P('variation', 'a console host in System32 whose parent is in the chain', 'conhost.exe', S32 + 'conhost.exe', 'own-console', pid=9100, parent=9000),
    P('gap', 'the Defender engine reached through short folder names is offered; Windows itself refuses to end it', 'MsMpEng.exe', 'C:\\PROGRA~3\\MICROS~1\\WINDOW~1\\Platform\\4.18\\MsMpEng.exe', ''),
]

T0 = 639000000000000000
IDENTITY = [
    {'cls': 'positive', 'label': 'the listed process', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': T0}}, 'expect': 'Running'},
    {'cls': 'positive', 'label': 'start time five ticks apart (rounding of the two clocks)', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': T0 + 5}}, 'expect': 'Running'},
    {'cls': 'positive', 'label': 'exactly one microsecond apart', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': T0 - 10}}, 'expect': 'Running'},
    {'cls': 'negative', 'label': 'the process has ended', 'pid': 5000, 'started': str(T0), 'table': {}, 'expect': 'Ended'},
    {'cls': 'negative', 'label': 'the id belongs to a process started a second later', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': T0 + 10 ** 7}}, 'expect': 'Ended'},
    {'cls': 'negative', 'label': 'the id belongs to a process started eleven ticks later', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': T0 + 11}}, 'expect': 'Ended'},
    {'cls': 'negative', 'label': 'Windows does not report the start time', 'pid': 5000, 'started': str(T0), 'table': {5000: {'start': -1}}, 'expect': 'error'},
    {'cls': 'negative', 'label': 'the target has no start time', 'pid': 5000, 'started': '', 'table': {5000: {'start': T0}}, 'expect': 'error'},
    {'cls': 'negative', 'label': 'the start time is not a number', 'pid': 5000, 'started': '2026-12-04T10:00:00Z', 'table': {5000: {'start': T0}}, 'expect': 'error'},
    {'cls': 'negative', 'label': 'process id 4', 'pid': 4, 'started': str(T0), 'table': {4: {'start': T0}}, 'expect': 'error'},
    {'cls': 'negative', 'label': 'process id 0 (the text was not a number)', 'pid': 0, 'started': str(T0), 'table': {}, 'expect': 'error'},
]

CHAINS = [
    {'label': 'started from a terminal started from the shell', 'pid': 9000,
     'table': {9000: {'start': 300, 'parent': 8000}, 8000: {'start': 200, 'parent': 7000}, 7000: {'start': 100, 'parent': 600}}, 'expect': [9000, 8000, 7000]},
    {'label': 'the parent id now belongs to a younger process', 'pid': 9000,
     'table': {9000: {'start': 300, 'parent': 8000}, 8000: {'start': 400, 'parent': 7000}, 7000: {'start': 100, 'parent': 0}}, 'expect': [9000]},
    {'label': 'the parent has ended', 'pid': 9000, 'table': {9000: {'start': 300, 'parent': 8000}}, 'expect': [9000]},
    {'label': 'a loop of parent ids', 'pid': 9000, 'table': {9000: {'start': 300, 'parent': 8000}, 8000: {'start': 200, 'parent': 9000}}, 'expect': [9000, 8000]},
    {'label': 'the chain ends at the kernel', 'pid': 9000, 'table': {9000: {'start': 300, 'parent': 4}, 4: {'start': 1, 'parent': 0}}, 'expect': [9000]},
    {'label': 'Windows reports nothing about Palisade itself', 'pid': 9000, 'table': {}, 'expect': [9000]},
]

HOSTS = [
    {'cls': 'positive', 'label': 'the service host', 'path': S32 + 'svchost.exe', 'expect': True},
    {'cls': 'positive', 'label': 'the 32-bit service host', 'path': SYSROOT + '\\SysWOW64\\svchost.exe', 'expect': True},
    {'cls': 'variation', 'label': 'as the registry of most PCs spells it', 'path': 'C:\\WINDOWS\\system32\\svchost.exe', 'expect': True},
    {'cls': 'negative', 'label': 'svchost.exe in ProgramData', 'path': PD + 'svchost.exe', 'expect': False},
    {'cls': 'negative', 'label': 'svchost.exe in the Windows folder', 'path': SYSROOT + '\\svchost.exe', 'expect': False},
    {'cls': 'negative', 'label': 'svchost.exe in a user profile', 'path': 'C:\\Users\\u\\AppData\\Roaming\\svchost.exe', 'expect': False},
    {'cls': 'negative', 'label': 'svchost.exe below System32', 'path': S32 + 'wbem\\svchost.exe', 'expect': False},
    {'cls': 'negative', 'label': 'another program in System32', 'path': S32 + 'spoolsv.exe', 'expect': False},
    {'cls': 'negative', 'label': 'no program', 'path': '', 'expect': False},
    {'cls': 'variation', 'label': 'a soft hyphen in the name', 'path': S32 + 'svc' + SHY + 'host.exe', 'expect': False},
    {'cls': 'gap', 'label': 'the real host spelled with a step back is rated as a program of its own (it is signed by Windows)', 'path': SYSROOT + '\\Temp\\..\\System32\\svchost.exe', 'expect': False},
]

SHARES = [
    {'cls': 'positive', 'label': 'a share somebody made', 'name': 'Public', 'special': False, 'expect': ''},
    {'cls': 'positive', 'label': 'a hidden share somebody made', 'name': 'Data$', 'special': False, 'expect': ''},
    {'cls': 'positive', 'label': 'a name that only begins like a drive share', 'name': 'C$backup', 'special': False, 'expect': ''},
    {'cls': 'negative', 'label': 'the admin share', 'name': 'ADMIN$', 'special': True, 'expect': 'own'},
    {'cls': 'negative', 'label': 'a drive share', 'name': 'C$', 'special': True, 'expect': 'own'},
    {'cls': 'negative', 'label': 'the pipe share', 'name': 'IPC$', 'special': True, 'expect': 'own'},
    {'cls': 'negative', 'label': 'the printer driver share', 'name': 'print$', 'special': False, 'expect': 'own'},
    {'cls': 'negative', 'label': 'the logon script share of a domain controller', 'name': 'NETLOGON', 'special': False, 'expect': 'own'},
    {'cls': 'negative', 'label': 'the policy share of a domain controller', 'name': 'SYSVOL', 'special': False, 'expect': 'own'},
    {'cls': 'negative', 'label': 'a share Windows marks as its own under an ordinary name', 'name': 'FAX', 'special': True, 'expect': 'own'},
    {'cls': 'variation', 'label': 'lower case', 'name': 'sysvol', 'special': False, 'expect': 'own'},
    {'cls': 'variation', 'label': 'a drive share that Windows did not mark', 'name': 'd$', 'special': False, 'expect': 'own'},
    {'cls': 'negative', 'label': 'no name', 'name': '', 'special': False, 'expect': 'name'},
    {'cls': 'negative', 'label': 'a line break at the end of the name', 'name': 'Public\n', 'special': False, 'expect': 'name'},
    {'cls': 'negative', 'label': 'a name longer than a share name can be', 'name': 'x' * 81, 'special': False, 'expect': 'name'},
]

SHARE_LIST = ['Public', 'Data', 'Scans [old]', 'Team*']
FINDS = [
    {'label': 'the exact name', 'name': 'Public', 'expect': ['Public']},
    {'label': 'another case', 'name': 'public', 'expect': ['Public']},
    {'label': 'a star is not a pattern', 'name': '*', 'expect': []},
    {'label': 'a question mark is not a pattern', 'name': 'Publi?', 'expect': []},
    {'label': 'brackets are not a set', 'name': '[Pp]ublic', 'expect': []},
    {'label': 'a name with brackets finds itself', 'name': 'Scans [old]', 'expect': ['Scans [old]']},
    {'label': 'a name with a star finds itself only', 'name': 'Team*', 'expect': ['Team*']},
    {'label': 'the beginning of a name', 'name': 'Pub', 'expect': []},
    {'label': 'no name', 'name': '', 'expect': []},
]

COMMON = PD + 'Microsoft\\Windows\\Start Menu\\Programs\\Startup'
USER = 'C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup'
FOLDERS = [COMMON, USER]


def F(cls, label, path, expect, folders=None):
    return {'cls': cls, 'label': label, 'path': path, 'folders': folders or FOLDERS, 'expect': expect}


STARTUP = [
    F('positive', 'a shortcut for all users', COMMON + '\\updater.lnk', ''),
    F('positive', 'a script of the signed-in user', USER + '\\run.vbs', ''),
    F('positive', 'a program placed in the folder', USER + '\\helper.exe', ''),
    F('positive', 'a name with brackets and a second dot', COMMON + '\\tool [x64].v2.cmd', ''),
    F('variation', 'the folder in another case', COMMON.upper() + '\\updater.lnk', ''),
    F('negative', 'a folder below the Startup folder', COMMON + '\\sub\\updater.lnk', 'outside'),
    F('negative', 'a file somewhere else', 'C:\\Temp\\updater.lnk', 'outside'),
    F('negative', 'the Startup folder of another profile', 'C:\\Users\\other\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk', 'outside'),
    F('negative', 'the file that describes the folder', COMMON + '\\desktop.ini', 'ini'),
    F('variation', 'the same in capitals', COMMON + '\\DESKTOP.INI', 'ini'),
    F('negative', 'a second data stream', COMMON + '\\updater.lnk:payload', 'name'),
    F('negative', 'a name that ends in a dot', COMMON + '\\updater.lnk.', 'name'),
    F('negative', 'a name that ends in a space', COMMON + '\\updater.lnk ', 'name'),
    F('negative', 'a pattern', COMMON + '\\*.lnk', 'name'),
    F('negative', 'the folder itself', COMMON + '\\', 'name'),
    F('negative', 'a step back out of the folder and in again', COMMON + '\\..\\Startup\\updater.lnk', 'outside'),
    F('negative', 'a relative path', 'updater.lnk', 'local'),
    F('negative', 'a Startup folder on a file server', '\\\\server\\profiles\\u\\Startup\\updater.lnk', 'local', folders=['\\\\server\\profiles\\u\\Startup']),
    F('negative', 'a quote in the path', COMMON + '\\up"dater.lnk', 'chars'),
    F('negative', 'a control character in the path', COMMON + '\\up\tdater.lnk', 'chars'),
    F('negative', 'no path', '', 'chars'),
    F('negative', 'a forward slash in the last part: Windows would look in a folder below', COMMON + '\\sub/updater.lnk', 'chars'),
    F('negative', 'the root of a drive set as Startup folder', 'C:\\updater.lnk', 'outside', folders=['C:\\']),
    F('gap', 'forward slashes are refused although Windows would find the file', COMMON.replace('\\', '/') + '/updater.lnk', 'chars'),
    F('variation', 'a file name that begins with a combining mark, directly in the folder', COMMON + '\\' + chr(0x301) + 'x.lnk', ''),
    F('variation', 'the same in a folder below: the last separator is the one before the mark', COMMON + '\\sub\\' + chr(0x301) + 'x.lnk', 'outside'),
    F('variation', 'a folder whose name is Startup with a soft hyphen after it', COMMON + chr(0xAD) + '\\x.lnk', 'outside'),
]


def C(cls, name, **props):
    d = {'class': cls, 'name': name}
    d.update(props)
    return d


def B(cons, flt):
    return {'consumer': cons, 'filter': flt}


CL, AS = 'CommandLineEventConsumer', 'ActiveScriptEventConsumer'
WMI = [
    {'cls': 'positive', 'label': 'one consumer, one filter, one binding', 'class': CL, 'name': 'Updater',
     'world': {'consumers': [C(CL, 'Updater', CommandLineTemplate='powershell -enc AAAA')], 'filters': [{'name': 'UpdFilter'}],
               'bindings': [B({'class': CL, 'name': 'Updater'}, {'class': '__EventFilter', 'name': 'UpdFilter'})]},
     'expect': [['binding', 0], ['consumer', CL, 'Updater'], ['filter', 'UpdFilter']]},
    {'cls': 'positive', 'label': 'a filter that another consumer also uses stays', 'class': CL, 'name': 'A',
     'world': {'consumers': [C(CL, 'A'), C(CL, 'B')], 'filters': [{'name': 'Shared'}],
               'bindings': [B({'class': CL, 'name': 'A'}, {'name': 'Shared'}), B({'class': CL, 'name': 'B'}, {'name': 'Shared'})]},
     'expect': [['binding', 0], ['consumer', CL, 'A']]},
    {'cls': 'positive', 'label': 'two classes with a consumer of the same name', 'class': CL, 'name': 'X',
     'world': {'consumers': [C(CL, 'X'), C(AS, 'X', ScriptText='CreateObject("WScript.Shell").Run "calc"')], 'filters': [{'name': 'F1'}, {'name': 'F2'}],
               'bindings': [B({'class': CL, 'name': 'X'}, {'name': 'F1'}), B({'class': AS, 'name': 'X'}, {'name': 'F2'})]},
     'expect': [['binding', 0], ['consumer', CL, 'X'], ['filter', 'F1']]},
    {'cls': 'positive', 'label': 'bound to two filters, one of them shared', 'class': AS, 'name': 'Twice',
     'world': {'consumers': [C(AS, 'Twice'), C(CL, 'Other')], 'filters': [{'name': 'Own'}, {'name': 'Shared'}, {'name': 'Unrelated'}],
               'bindings': [B({'class': AS, 'name': 'Twice'}, {'name': 'Own'}), B({'class': AS, 'name': 'Twice'}, {'name': 'Shared'}), B({'class': CL, 'name': 'Other'}, {'name': 'Shared'})]},
     'expect': [['binding', 0], ['binding', 1], ['consumer', AS, 'Twice'], ['filter', 'Own']]},
    {'cls': 'positive', 'label': 'a consumer nothing is bound to', 'class': CL, 'name': 'Orphan',
     'world': {'consumers': [C(CL, 'Orphan')], 'filters': [{'name': 'Lonely'}], 'bindings': []},
     'expect': [['consumer', CL, 'Orphan']]},
    {'cls': 'variation', 'label': 'the binding gives object paths instead of objects', 'class': CL, 'name': 'Pathy',
     'world': {'consumers': [C(CL, 'Pathy')], 'filters': [{'name': 'PF'}],
               'bindings': [B('\\\\PC\\ROOT\\subscription:CommandLineEventConsumer.Name="Pathy"', '__EventFilter.Name="PF"')]},
     'expect': [['binding', 0], ['consumer', CL, 'Pathy'], ['filter', 'PF']]},
    {'cls': 'variation', 'label': 'a quote and a backslash in the name, as an object path', 'class': CL, 'name': 'a"b\\c',
     'world': {'consumers': [C(CL, 'a"b\\c')], 'filters': [{'name': 'QF'}],
               'bindings': [B('CommandLineEventConsumer.Name="a\\"b\\\\c"', '__EventFilter.Name="QF"')]},
     'expect': [['binding', 0], ['consumer', CL, 'a"b\\c'], ['filter', 'QF']]},
    {'cls': 'variation', 'label': 'the name asked for in another case', 'class': 'commandlineeventconsumer', 'name': 'UPDATER',
     'world': {'consumers': [C(CL, 'Updater')], 'filters': [{'name': 'UpdFilter'}], 'bindings': [B({'class': CL, 'name': 'updater'}, {'name': 'updfilter'})]},
     'expect': [['binding', 0], ['consumer', CL, 'Updater'], ['filter', 'UpdFilter']]},
    {'cls': 'negative', 'label': 'a binding names the consumer without its class: nothing is touched', 'class': CL, 'name': 'Vague',
     'world': {'consumers': [C(CL, 'Vague'), C(AS, 'Vague')], 'filters': [{'name': 'VF'}], 'bindings': [B({'name': 'Vague'}, {'name': 'VF'})]},
     'expect': 'error'},
    {'cls': 'negative', 'label': 'the event log consumer Windows installs', 'class': 'NTEventLogEventConsumer', 'name': 'SCM Event Log Consumer',
     'world': {'consumers': [C('NTEventLogEventConsumer', 'SCM Event Log Consumer')], 'filters': [{'name': 'SCM Event Log Filter'}],
               'bindings': [B({'class': 'NTEventLogEventConsumer', 'name': 'SCM Event Log Consumer'}, {'name': 'SCM Event Log Filter'})]},
     'expect': 'error'},
    {'cls': 'negative', 'label': 'the test consumer of Windows with its own command', 'class': CL, 'name': 'BVTConsumer',
     'world': {'consumers': [C(CL, 'BVTConsumer', CommandLineTemplate='cscript KernCap.vbs')], 'filters': [{'name': 'BVTFilter'}],
               'bindings': [B({'class': CL, 'name': 'BVTConsumer'}, {'name': 'BVTFilter'})]},
     'expect': 'error'},
    {'cls': 'variation', 'label': 'the name of the test consumer with another command', 'class': CL, 'name': 'BVTConsumer',
     'world': {'consumers': [C(CL, 'BVTConsumer', CommandLineTemplate='cmd /c C:\\Users\\Public\\a.bat')], 'filters': [{'name': 'BVTFilter'}],
               'bindings': [B({'class': CL, 'name': 'BVTConsumer'}, {'name': 'BVTFilter'})]},
     'expect': [['binding', 0], ['consumer', CL, 'BVTConsumer'], ['filter', 'BVTFilter']]},
    {'cls': 'negative', 'label': 'no such consumer', 'class': CL, 'name': 'Gone',
     'world': {'consumers': [C(CL, 'Other')], 'filters': [{'name': 'OF'}], 'bindings': [B({'class': CL, 'name': 'Other'}, {'name': 'OF'})]},
     'expect': []},
    {'cls': 'negative', 'label': 'a class name that is not a class name', 'class': 'CommandLineEventConsumer; x', 'name': 'Updater',
     'world': {'consumers': [C(CL, 'Updater')], 'filters': [], 'bindings': []}, 'expect': 'error'},
    {'cls': 'negative', 'label': 'no name', 'class': CL, 'name': '',
     'world': {'consumers': [C(CL, 'Updater')], 'filters': [], 'bindings': []}, 'expect': 'error'},
]

KNOWN_LSA = ['msv1_0', 'kerberos', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'schannel', 'scecli', '""', '']
EXACT = [
    {'cls': 'positive', 'label': 'a stock package', 'text': 'msv1_0', 'expect': True},
    {'cls': 'negative', 'label': 'a package that is not stock', 'text': 'mimilib', 'expect': False},
    {'cls': 'variation', 'label': 'a stock name with a soft hyphen inside', 'text': 'msv1' + SHY + '_0', 'expect': False},
    {'cls': 'variation', 'label': 'a stock name with a NUL after it', 'text': 'kerberos' + NUL, 'expect': False},
    {'cls': 'variation', 'label': 'a stock name with a space after it', 'text': 'schannel ', 'expect': False},
]

JOURNAL = []
for _kind in NEW_KINDS:
    for _mode in ('Restore', 'Replay'):
        for _own in (True, False):
            for _desired in (('Running', 'Ended') if _kind == 'Process' else (('Shared', 'Absent') if _kind == 'Share' else ('Present', 'Absent'))):
                if _kind == 'Process':
                    _exp = 'never'
                elif _kind in ('WmiSub', 'Share'):
                    _exp = 'never' if (_mode == 'Restore' or _desired != 'Absent') else 'blocked'
                else:
                    _exp = 'allowed' if (_desired == 'Absent' or _own) else 'never'
                JOURNAL.append({'kind': _kind, 'mode': _mode, 'own': _own, 'desired': _desired, 'expect': _exp})

EQUAL = [
    {'kind': 'Process', 'a': {'State': 'Running', 'Name': 'x.exe'}, 'b': {'State': 'Ended'}, 'expect': False},
    {'kind': 'Process', 'a': {'State': 'Ended'}, 'b': {'State': 'Ended'}, 'expect': True},
    {'kind': 'WmiSub', 'a': {'State': 'Present', 'Runs': 'cmd'}, 'b': {'State': 'Absent'}, 'expect': False},
    {'kind': 'Share', 'a': {'State': 'Absent'}, 'b': {'State': 'Absent'}, 'expect': True},
    {'kind': 'StartupFile', 'a': {'State': 'Present', 'Sha256': 'aa' * 32}, 'b': {'State': 'Absent'}, 'expect': False},
    {'kind': 'StartupFile', 'a': {'State': 'Present', 'Sha256': 'aa' * 32}, 'b': {'State': 'Present', 'Sha256': 'AA' * 32}, 'expect': True},
    {'kind': 'StartupFile', 'a': {'State': 'Present', 'Sha256': 'aa' * 32}, 'b': {'State': 'Present', 'Sha256': 'bb' * 32}, 'expect': False},
    {'kind': 'StartupFile', 'a': {'State': 'Present', 'Sha256': 'aa' * 32}, 'b': {'State': 'Present'}, 'expect': True},
    {'kind': 'StartupFile', 'a': {'State': 'Absent'}, 'b': {'State': 'Absent'}, 'expect': True},
]


# ------------------------------------------------------------------ checks
def share_code(why):
    return {'': '', 'This is not a share name.': 'name'}.get(why, 'own')


def run(opts=None):
    """A1 over the whole corpus. Returns the list of cases whose answer differs from the label."""
    bad = []
    for c in PROCESSES:
        got = proc_refusal(c['pid'], c['name'], c['path'], c['parent'], SELF, opts)[0]
        if got != c['expect']:
            bad.append('process %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in IDENTITY:
        try:
            got = proc_state(c['pid'], c['started'], c['table'], opts)
        except Refused:
            got = 'error'
        if got != c['expect']:
            bad.append('identity %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in CHAINS:
        got = self_chain(c['pid'], c['table'], opts)
        if got != c['expect']:
            bad.append('chain %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in HOSTS:
        if service_host_image(c['path'], opts) != c['expect']:
            bad.append('service host %r: labelled %r' % (c['label'], c['expect']))
    for c in SHARES:
        got = share_code(share_refusal(c['name'], c['special'], opts))
        if got != c['expect']:
            bad.append('share %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in FINDS:
        got = [s['Name'] for s in find_exact_share(c['name'], [{'Name': n} for n in SHARE_LIST])]
        if got != c['expect']:
            bad.append('share lookup %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in STARTUP:
        got = startup_refusal(c['path'], c['folders'], opts)[0]
        if got != c['expect']:
            bad.append('startup file %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in WMI:
        try:
            got = wmi_remove(c['world'], c['class'], c['name'], opts)
        except Refused:
            got = 'error'
        if got != c['expect']:
            bad.append('subscription %r: %r, labelled %r' % (c['label'], got, c['expect']))
    for c in EXACT:
        if exact_in(c['text'].lower(), KNOWN_LSA, opts) != c['expect']:
            bad.append('exact comparison %r: labelled %r' % (c['label'], c['expect']))
    for c in JOURNAL:
        got = journal_outcome(c['kind'], c['mode'], c['desired'], c['own'], opts=opts)
        if got != c['expect']:
            bad.append('journal %s %s %s own=%s: %r, labelled %r' % (c['kind'], c['mode'], c['desired'], c['own'], got, c['expect']))
    for c in EQUAL:
        if state_equal(c['kind'], c['a'], c['b']) != c['expect']:
            bad.append('state equality %s %r %r: labelled %r' % (c['kind'], c['a'], c['b'], c['expect']))
    return bad


def spellings(folder, name):
    """Ways of writing a file in a folder that Windows resolves to that file, or that Palisade cannot rule out."""
    full = folder + '\\' + name
    rel = folder[len(SYSROOT) + 1:] if folder.lower().startswith(SYSROOT.lower() + '\\') else None
    out = [full, full.upper(), full.lower(), '\\??\\' + full, '\\\\?\\' + full, full.replace('\\', '/'),
           folder + '\\.\\' + name, folder + '\\..\\' + folder[folder.rfind('\\') + 1:] + '\\' + name, '', '   ', '\\Device\\HarddiskVolume3' + full[2:]]
    if rel:
        out += ['\\SystemRoot\\' + rel + '\\' + name, '\\systemroot\\' + rel.upper() + '\\' + name, rel + '\\' + name]
    return out


LOOKALIKE_DIRS = ['C:\\Users\\Public', SYSROOT, SYSROOT + '\\Temp', SYSROOT + '\\System32\\drivers', SYSROOT + '\\System32x', SYSROOT + '\\System3',
                  'C:\\ProgramData', 'D:', '\\\\fileserver\\tools', 'C:\\Windows.old\\Windows\\System32', 'C:\\Users\\u\\AppData\\Local\\Temp\\System32']


def check_matrix(opts=None):
    """A2. Returns problems."""
    bad = []
    for r in RULES['procProtected']:
        if r['where'] == 'nopath':
            for n in r['names']:
                if proc_refusal(5000, n, '', 600, SELF, opts)[0] != r['id']:
                    bad.append('%s without a program file is not refused' % n)
                if proc_refusal(5000, n, 'C:\\Tools\\' + n + '.exe', 600, SELF, opts)[0] != '':
                    bad.append('a program called %s is refused' % n)
            continue
        homes = list(SYS_DIRS_RAW)
        if r['where'] == 'defender':
            homes += ['C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.1-0', 'C:\\Program Files\\Windows Defender', 'C:\\Program Files\\Windows Defender Advanced Threat Protection']
        for n in r['names']:
            for h in homes:
                for sp in spellings(h, n):
                    for nm in (n, n.upper(), ' ' + n + ' '):
                        if proc_refusal(5000, nm, sp, 600, SELF, opts)[0] != r['id']:
                            bad.append('%s at %r is not refused' % (nm, sp))
            for d in LOOKALIKE_DIRS:
                if proc_refusal(5000, n, d + '\\' + n, 600, SELF, opts)[0] != '':
                    bad.append('look-alike %s in %s is refused' % (n, d))
    return bad


SYS_DIRS_RAW = [SYSROOT + '\\System32', SYSROOT + '\\SysWOW64']


def check_identity(opts=None):
    """A3."""
    bad = []
    for delta in (-10 ** 7, -1000, -11, -10, -1, 0, 1, 10, 11, 1000, 10 ** 7):
        got = proc_state(5000, str(T0), {5000: {'start': T0 + delta}}, opts)
        want = 'Running' if abs(delta) <= 10 else 'Ended'
        if got != want:
            bad.append('start time %+d ticks apart reads %s' % (delta, got))
    for other in (5001, 4999, 50000):
        if proc_state(5000, str(T0), {other: {'start': T0}}, opts) != 'Ended':
            bad.append('another process id with the same start time reads Running')
    return bad


def check_self(opts=None):
    """A4."""
    bad = []
    for c in CHAINS:
        chain = self_chain(c['pid'], c['table'], opts)
        if chain[0] != c['pid']:
            bad.append('chain %r does not begin with Palisade itself' % c['label'])
    for pid in SELF:
        for name, path in (('powershell.exe', S32 + 'WindowsPowerShell\\v1.0\\powershell.exe'), ('cmd.exe', S32 + 'cmd.exe'), ('explorer.exe', SYSROOT + '\\explorer.exe'), ('x.exe', '')):
            if proc_refusal(pid, name, path, 1, SELF, opts)[0] == '':
                bad.append('PID %d of the chain is offered as %s' % (pid, name))
    for parent in SELF:
        for name in ('conhost.exe', 'CONHOST.EXE', 'OpenConsole.exe'):
            for path in (S32 + name, 'C:\\Program Files\\WindowsApps\\T\\' + name, ''):
                if proc_refusal(8500, name, path, parent, SELF, opts)[0] == '':
                    bad.append('the console host %s under PID %d is offered' % (name, parent))
    return bad


def random_world(rng):
    classes = [CL, AS, 'LogFileEventConsumer']
    names = ['A', 'B', 'C', 'a']
    cons, seen = [], set()
    for _ in range(rng.randint(1, 5)):
        k = (rng.choice(classes), rng.choice(names))
        if (k[0].lower(), k[1].lower()) in seen:
            continue
        seen.add((k[0].lower(), k[1].lower()))
        cons.append(C(k[0], k[1]))
    filters = [{'name': 'F%d' % i} for i in range(rng.randint(0, 4))]
    binds, bseen = [], set()
    for _ in range(rng.randint(0, 7)):
        if not filters:
            break
        c = rng.choice(cons)
        f = rng.choice(filters)
        key = (c['class'].lower(), c['name'].lower(), f['name'].lower())
        if key in bseen:
            continue
        bseen.add(key)
        binds.append(B({'class': c['class'], 'name': c['name'].upper() if rng.random() < 0.3 else c['name']}, {'name': f['name']}))
    return {'consumers': cons, 'filters': filters, 'bindings': binds}


def check_wmi_world(world, cls, name, opts=None):
    """A5 on one world: what is left after a removal."""
    bad = []
    try:
        removed = wmi_remove(world, cls, name, opts)
    except Refused:
        return bad
    after = wmi_after(world, removed)
    mine = (cls.lower(), name.lower())
    for b in after['bindings']:
        c, n = wmi_ref(b['consumer'])
        if (c.lower(), n.lower()) == mine:
            bad.append('a binding of the removed consumer is left')
    for b in world['bindings']:
        c, n = wmi_ref(b['consumer'])
        if (c.lower(), n.lower()) != mine and b not in after['bindings']:
            bad.append('a binding of %s %s was removed with %s %s' % (c, n, cls, name))
    for c in world['consumers']:
        if (c['class'].lower(), c['name'].lower()) != mine and c not in after['consumers']:
            bad.append('consumer %s %s was removed with %s %s' % (c['class'], c['name'], cls, name))
    left = {f['name'].lower() for f in after['filters']}
    for b in after['bindings']:
        if wmi_ref(b['filter'])[1].lower() not in left:
            bad.append('a binding that is left points to a filter that was removed')
    bound_before = {wmi_ref(b['filter'])[1].lower() for b in world['bindings'] if (wmi_ref(b['consumer'])[0].lower(), wmi_ref(b['consumer'])[1].lower()) == mine}
    bound_after = {wmi_ref(b['filter'])[1].lower() for b in after['bindings']}
    for f in world['filters']:
        fn = f['name'].lower()
        if fn in bound_before and fn not in bound_after and fn in left:
            bad.append('filter %s only the removed consumer used is left' % f['name'])
        if fn not in bound_before and fn not in left:
            bad.append('filter %s the removed consumer never used was removed' % f['name'])
    return bad


def check_wmi(opts=None):
    bad = []
    for c in WMI:
        bad += check_wmi_world(c['world'], c['class'], c['name'], opts)
    rng = random.Random(53)
    for _ in range(400):
        w = random_world(rng)
        target = rng.choice(w['consumers'])
        bad += check_wmi_world(w, target['class'], target['name'], opts)
    return bad


def check_startup(opts=None):
    """A6: whatever is accepted is, by ntpath's own reading, a plain file name directly in a Startup folder."""
    bad = []
    rng = random.Random(54)
    bits = ['\\', '..', '.', ' ', ':', '*', '?', '/', 'x', 'sub', 'Startup', '$DATA', 'a.lnk', '"', '<', '|']
    base = [COMMON + '\\updater.lnk', USER + '\\run.vbs', COMMON, USER + '\\']
    for _ in range(6000):
        p = rng.choice(base)
        for _ in range(rng.randint(1, 4)):
            pos = rng.randint(max(0, len(p) - 24), len(p))
            p = p[:pos] + rng.choice(bits) + p[pos:]
        code = startup_refusal(p, FOLDERS, opts)[0]
        if code != '':
            continue
        d, leaf = ntpath.split(p)
        ok = (ntpath.normpath(p) == p and any(same(d, f) for f in FOLDERS) and leaf not in ('', '.', '..')
              and not re.search(r'[:*?/"<>|]', leaf) and not leaf.endswith(('.', ' ')))
        if not ok:
            bad.append('accepted %r' % p)
    return bad


def check_journal(opts=None):
    """A7."""
    bad = []
    for kind in NEW_KINDS:
        for mode in ('Restore', 'Replay'):
            for own in (True, False):
                for desired in ('Running', 'Ended', 'Present', 'Shared', 'Absent', ''):
                    for reversible in (None, True, False):
                        got = journal_outcome(kind, mode, desired, own, reversible=reversible, opts=opts)
                        if kind == 'Process' and got != 'never':
                            bad.append('a journal entry may %s a process (%s, own=%s)' % (mode.lower(), desired, own))
                        if kind in ('WmiSub', 'Share') and desired != 'Absent' and got != 'never':
                            bad.append('a journal entry may create a %s' % kind)
                        if kind == 'StartupFile' and desired == 'Present' and not own and got != 'never':
                            bad.append('a file may be put back into a Startup folder from a foreign or damaged entry')
                        if kind in ONCE_KINDS and mode == 'Restore' and reversible is None and got != 'never':
                            bad.append('%s can be restored' % kind)
    return bad


def func_body(src, name):
    m = re.search(r'^function ' + re.escape(name) + r' \{\n(.*?)^\}', src, re.M | re.S)
    return m.group(1) if m else ''


def check_source():
    """A8."""
    bad = []
    for k in NEW_KINDS:
        if k not in KNOWN_KINDS:
            bad.append('%s is not in $script:PlKnownKinds' % k)
        for fn in ('Get-PlTargetKey', 'Get-PlTargetLabelText', 'Get-PlTargetState', 'Set-PlTargetState', 'Format-PlState', 'Test-PlStateEqual'):
            if not re.search(r"\$kind -eq '%s'" % k, func_body(PROV, fn)):
                bad.append('%s does not know the kind %s' % (fn, k))
    notes = re.search(r'^\$script:PlOnceNotes = @\{\n(.*?)\n\}', SRC['77_commands.ps1'], re.M | re.S)
    note_kinds = re.findall(r'^\s*(\w+)\s*=', notes.group(1), re.M) if notes else []
    if sorted(note_kinds) != sorted(ONCE_KINDS):
        bad.append('$script:PlOnceNotes covers %s, $script:PlOnceKinds lists %s' % (sorted(note_kinds), sorted(ONCE_KINDS)))
    if 'StartupFile' in ONCE_KINDS or sorted(set(NEW_KINDS) - set(ONCE_KINDS)) != ['StartupFile']:
        bad.append('of the four kinds, exactly the Startup file is undone from the journal')
    if "$script:PlOnceKinds -contains $kind" not in func_body(SRC['50_changes.ps1'], 'Test-PlReversible'):
        bad.append('Test-PlReversible does not go by $script:PlOnceKinds')
    m = re.search(r'^\$script:PlProcStartSlack = (\d+)', PROV, re.M)
    if not m or int(m.group(1)) != SLACK:
        bad.append('the start-time tolerance differs between the source and this port')
    body = func_body(PROV, 'Get-PlProcessRefusal')
    for code, text in (('kernel-pid', 'It is the Windows kernel itself.'), ('self', 'It is Palisade itself. Close its window instead.'),
                       ('ancestor', 'Palisade was started from it: ending it would close Palisade before the change is recorded.'),
                       ('own-console', 'It draws the console window that Palisade runs in.')):
        if ("'" + text + "'") not in body:
            bad.append('Get-PlProcessRefusal does not give the sentence for %s that this port gives' % code)
    for fn, texts in (('Get-PlShareRefusal', ('This is not a share name.', 'Windows creates this share itself and creates it again when the Server service starts.')),
                      ('Get-PlStartupFileRefusal', tuple(startup_refusal(c['path'], c['folders'])[1] for c in STARTUP if c['expect']))):
        for text in set(texts):
            if ("'" + text.replace("'", "''") + "'") not in func_body(PROV, fn):
                bad.append('%s does not give the sentence %r' % (fn, text[:50]))
    # No provider of the four hands a name to a cmdlet that changes something: the object is passed.
    for fn, banned in (('Remove-PlShareObject', r'Remove-SmbShare\s+-Name'), ('Set-PlShareState', r'Remove-SmbShare'), ('Set-PlWmiSubState', r'Remove-CimInstance|-Query|-Filter'),
                       ('Remove-PlCimObject', r'-Query|-Namespace'), ('Set-PlProcessState', r'Stop-Process|taskkill'), ('Stop-PlProcessExact', r'Stop-Process|taskkill|-Name')):
        if re.search(banned, func_body(PROV, fn)):
            bad.append('%s reaches its object by name or query' % fn)
    if 'Remove-Item' in func_body(PROV, 'Set-PlStartupFileState') or '.Delete(' in func_body(PROV, 'Set-PlStartupFileState'):
        bad.append('Set-PlStartupFileState deletes something')
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--corpus', action='store_true')
    args = ap.parse_args()

    for b in run():
        problem('A1', b)
    for b in check_matrix():
        problem('A2', b)
    for b in check_identity():
        problem('A3', b)
    for b in check_self():
        problem('A4', b)
    for b in check_wmi():
        problem('A5', b)
    for b in check_startup():
        problem('A6', b)
    for b in check_journal():
        problem('A7', b)
    for b in check_source():
        problem('A8', b)

    checks = (run, check_matrix, check_identity, check_self, check_wmi, check_startup, check_journal)
    variants = [('W1 a protected name is refused wherever the program is', 'name_only'), ('W2 folders are compared with regard to case', 'case_sensitive_dir'),
                ('W3 a program file Windows does not report counts as a look-alike', 'empty_path_lookalike'), ('W4 a process is known by its id alone', 'pid_only'),
                ('W5 the processes Palisade was started from may be ended', 'no_ancestors'), ('W6 bindings are matched by consumer name alone', 'wmi_name_only'),
                ('W7 every filter of a removed binding is removed', 'wmi_all_filters'), ('W8 any file name in a Startup folder is accepted', 'startup_no_leaf_rules'),
                ('W9 anything below a Startup folder is accepted', 'startup_prefix'), ('W10 a journal entry can end a process again', 'journal_process_replay'),
                ('W11 a quarantined file goes back from any change file', 'startup_restore_foreign'), ('W12 a share Windows marks as its own can be removed', 'share_no_special'),
                ('W13 steps back in a path are taken as written', 'dots_plain'), ('W14 start times a second apart count as the same', 'slack_huge'),
                ('W15 a service host is known by its file name', 'hosted_by_name'), ('W16 names are compared by the rules of a language', 'linguistic'),
                ('W17 a path is split by a search that follows the rules of a language', 'startup_linguistic_split')]
    caught = 0
    for name, flag in variants:
        if any(chk({flag: True}) for chk in checks):
            caught += 1
        else:
            problem('A9', 'wrong variant not caught by any check: ' + name)

    groups = (('processes', PROCESSES), ('identities', IDENTITY), ('service hosts', HOSTS), ('shares', SHARES), ('Startup files', STARTUP), ('subscriptions', WMI), ('names', EXACT))
    counts = {}
    for _, cases in groups:
        for c in cases:
            counts[c['cls']] = counts.get(c['cls'], 0) + 1
    total = sum(len(g[1]) for g in groups) + len(CHAINS) + len(FINDS) + len(JOURNAL) + len(EQUAL)
    print('actions: %d cases (%s, and %d of chains, lookups, journal rules and state comparisons); %d protected names in %d rows; %d of %d wrong variants caught' % (
        total, ', '.join('%d %s' % (counts[k], k) for k in ('positive', 'negative', 'variation', 'gap') if k in counts),
        len(CHAINS) + len(FINDS) + len(JOURNAL) + len(EQUAL), sum(len(r['names']) for r in RULES['procProtected']), len(RULES['procProtected']), caught, len(variants)))
    if PROBLEMS:
        for p in PROBLEMS[:60]:
            print('  ' + p)
        print('action harness: %d problem(s)' % len(PROBLEMS))
        return 1
    if args.corpus:
        def proc_case(c):
            code, why = proc_refusal(c['pid'], c['name'], c['path'], c['parent'], SELF)
            return dict(c, why=why)
        doc = {'about': 'Written by tests/action_harness.py --corpus. Every answer was labelled by hand; the Python port agrees with the labels. '
                        'tests/Actions.Tests.ps1 replays the cases against the functions of src/30_providers.ps1 and src/60_inventory.ps1. '
                        'Paths are written for a Windows folder of C:\\Windows; the suite rewrites them for the PC it runs on.',
               'systemRoot': SYSROOT, 'self': SELF, 'slack': SLACK,
               'processes': [proc_case(c) for c in PROCESSES],
               'identities': [dict(c, table=[{'pid': k, 'start': str(v['start'])} for k, v in c['table'].items()]) for c in IDENTITY],
               'chains': [dict(c, table=[{'pid': k, 'start': str(v['start']), 'parent': v.get('parent', 0)} for k, v in c['table'].items()]) for c in CHAINS],
               'hosts': HOSTS,
               'shares': [dict(c, why=share_refusal(c['name'], c['special'])) for c in SHARES],
               'shareList': SHARE_LIST, 'finds': FINDS,
               'startup': [dict(c, why=startup_refusal(c['path'], c['folders'])[1]) for c in STARTUP],
               'subscriptions': WMI,
               'knownLsa': KNOWN_LSA, 'exact': EXACT,
               'journal': JOURNAL, 'equal': EQUAL}
        text = json.dumps(doc, indent=1, ensure_ascii=True) + '\n'
        (HERE / 'action_corpus.json').write_bytes(text.encode('ascii'))
        print('wrote action_corpus.json: %d cases, %d bytes' % (total, len(text)))
    print('action harness: 0 problems')
    return 0


if __name__ == '__main__':
    sys.exit(main())
