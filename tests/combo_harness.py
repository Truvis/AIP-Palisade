#!/usr/bin/env python3
"""
Combination harness for Palisade's catalog-driven engine.

A line-by-line Python port of the PowerShell evaluation functions in src/30_providers.ps1
(Get-PlField semantics, Select-PlRuleValue, Get-PlEffectiveValue, Test-PlTargetPass,
Get-PlDesiredState, Test-PlStateEqual, Test-PlValueEqual) plus a simulated provider
read-back. It runs every catalog check x OS variant x mode and asserts the invariants the
change engine relies on:

  I1  every non-readonly target has a Recommended state, and applying it makes the target pass
  I2  the read-back of an applied state equals the requested state (otherwise every apply
      would be reported NotEffective)
  I3  a JSON round trip of the state (what the journal stores) still compares equal
  I4  Default states read back as "Default" in the Vs-default column and compare equal
  I5  Off states (quick toggles) differ from the hardened state, and every toggle can be
      turned both on and off (or is documented as one-way)
  I6  cmp data is self-consistent (rec inside ok/range, bits, absent/empty)
  I7  checks in a profile have at least one target that can be hardened on every OS
      variant where the check applies
  I8  Essential is a subset of Strict
  I9  scalar kinds (MpPref, Smb, NetProto, SecPol, EventLog, Audit, FwProfile) never get a desired state of
      "not present" (Set-PlTargetState refuses it rather than writing 0)
  I10 a desired state evaluates the same before and after it is written (Get-PlWeakeningNote and the
      review dialog judge desired states directly, so their shape must evaluate like a read-back)
  I11 generated baseline (MSB) registry targets require the value to be set: an absent value never
      passes, whatever the transcribed Windows default says. Except the ones of MSB_ABSENT_OK in tools/catalog_src.py
      (1.35.0): Microsoft removes that value, so not set is what the baseline wants, and there it has to pass
  I12 harden -> journal -> restore -> replay from the stock state: restoring the journaled BEFORE state
      reads back equal to it and is flagged as lowering protection, and replaying the journaled AFTER
      state passes again
  I13 every check says what it does and what people may notice once it is applied (does, effects),
      with a basis; VERIFIED side effects cite at least one https source, and the tooltip the GUI
      builds from them (Join-PlTip) leads with what the check does
  I14 every shipped profile validates and resolves; every entry in Default or Off mode has that state on
      at least one OS variant, and on a stock system each profile plans at least one change
  I15 firewall profile settings, with Set-NetFirewallProfile modelled from its documentation (the log size
      is a UInt64 from 1 to 32767; the other settings take the names of their type; NotConfigured is
      documented for Group Policy objects only, so the local store is modelled both taking and refusing
      it): from every local value a setting can have, Recommended, Default, restore and replay can be
      written, read back as what was asked for, and take effect; "Revert to defaults" plans nothing on a
      stock system and never writes NotConfigured for the firewall switch; a value that was asked for
      explicitly is always written. The 1.3.1 setter, catalog and comparison must fail this.
  I16 every value the engine writes in these runs (Recommended, Default, Off, a restored or replayed state)
      has the type its setter converts to or passes on: a start type sc.exe knows, an ASR action, a feature
      state, an audit value from 0 to 3, a whole number for [int] and [long], a Boolean or an enumeration
      number for Set-MpPreference and the SMB cmdlets
It also reports, per check, whether a stock (policy-absent) system passes, for review.

The PowerShell Pester suite tests/Combinations.Tests.ps1 runs the same invariants against
the real code with mocked providers on Windows.
"""
import base64
import copy
import itertools
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Read as text: importing the catalog source would build the catalog again.
MSB_ABSENT_PASSES = {'MSB-' + i for i in re.findall(r"'(\d+)'", re.search(r'^MSB_ABSENT_OK = \{([^}]*)\}', (ROOT / 'tools' / 'catalog_src.py').read_text(encoding='utf-8'), re.M).group(1))}
CAT = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))

# Every release of Windows 10 that Palisade runs on (1607 to 22H2: 1507 and 1511 have no PowerShell 5.1), then
# Windows 11, every release with a build of its own (1.24.0: 21H2, 22H2 and 26H2 too). A condition on a first build
# is only tested where a release below that build is in the list.
BUILDS = [14393, 15063, 16299, 17134, 17763, 18362, 18363, 19041, 19042, 19043, 19044, 19045, 22000, 22621, 22631, 26100, 26200, 26300, 28000]
# Twice where a monthly update brought settings (minUpdate, minUbr): before it and at a current revision.
UBRS = {19045: [2006, 6466, 7846], 22621: [3000, 6060], 22631: [6060, 7711], 26100: [5000, 9278, 9974]}
TEST_UBR = 5000  # the update number of the test PC in tests/Combinations.Tests.ps1
FAMILIES = ['Home', 'Pro', 'Enterprise', 'Education', 'LTSC']
FW_DEFAULTS = {'Enabled': 'True', 'DefaultInboundAction': 'Block', 'DefaultOutboundAction': 'Allow', 'AllowInboundRules': 'True',
               'LogBlocked': 'False', 'LogAllowed': 'False', 'LogMaxSizeKilobytes': '4096', 'NotifyOnListen': 'True'}


def _ps_table(name):
    """A one-line @{ Key = 'Value'; ... } table of the PowerShell source, so the model cannot drift from it."""
    src = (ROOT / 'src' / '30_providers.ps1').read_text(encoding='ascii')
    m = re.search(r'^\$script:' + name + r'\s*=\s*@\{(.*?)\}\s*$', src, re.M)
    if not m:
        sys.exit('combo harness: $script:%s not found in src/30_providers.ps1' % name)
    return dict(re.findall(r"(\w+)\s*=\s*'([^']*)'", m.group(1)))


# What NotConfigured stands for in the local store: the defaults Microsoft documents for managing a computer.
FW_COMPUTER_DEFAULTS = _ps_table('PlFwComputerDefaults')
# Set-NetFirewallProfile parameter types (Microsoft Learn): GpoBoolean, Action, and UInt64 for the log size.
FW_GPOBOOL = ('True', 'False', 'NotConfigured')
FW_VALUES = {'Enabled': FW_GPOBOOL, 'AllowInboundRules': FW_GPOBOOL, 'LogBlocked': FW_GPOBOOL, 'LogAllowed': FW_GPOBOOL,
             'NotifyOnListen': FW_GPOBOOL, 'DefaultInboundAction': ('NotConfigured', 'Allow', 'Block'),
             'DefaultOutboundAction': ('NotConfigured', 'Allow', 'Block')}
# refuses: the local store does not take NotConfigured (documented as valid for Group Policy objects only).
# legacy: Set-PlFwProfileState, the comparison and the catalog defaults as 1.3.1 shipped them.
FW_WORLD = {'refuses': False, 'legacy': False}
# Settings whose documented default is written out instead of NotConfigured (Set-PlFwProfileState).
FW_EXPLICIT = ('Enabled', 'LogMaxSizeKilobytes')
# The local values of a clean install as far as published Get-NetFirewallProfile output shows them (INFERENCE:
# sample output, not a Microsoft statement): the switch and the log size are written out, the rest is
# NotConfigured. The other possibility for each setting is checked as well.
FW_STOCK_SEEN = {'Enabled': 'True', 'LogMaxSizeKilobytes': '4096'}
FW_CHECKED = [0]
SETTER_CHECKS = [0]
FW_LEGACY = ['']
FW_FIXED = [0]

problems = []
notes = []
ROUNDTRIPS = [0]
NOTED = [0]
PROFILES = [0]


def join_tip(does, effects, advice=''):
    """Mirror of Join-PlTip: labeled parts, empty parts and repeated advice left out."""
    parts = []
    if does:
        parts.append('What it does: ' + does)
    if effects:
        parts.append('Side effects: ' + effects)
    if advice and advice != effects:
        parts.append('Before you apply: ' + advice)
    return '\r\n\r\n'.join(parts)


def problem(cid, msg):
    problems.append('%s: %s' % (cid, msg))


# ------------------------------------------------------------------ PowerShell semantics
def f(obj, name, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj[name] if name in obj else default
    return default


def ps_str(v):
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'True' if v else 'False'
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, list):
        return ' '.join(ps_str(x) for x in v)
    return str(v)


def to_number(v):
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r'[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?', s):
            return float(s)
        return None
    if isinstance(v, (int, float)):
        return float(v)
    return None


def to_bool(v):
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    return re.fullmatch(r'(?i)true|1|yes|on|enabled', ps_str(v).strip()) is not None


def value_equal(a, b):
    if a is None and b is None:
        return True
    if a is None or b is None:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return to_bool(a) == to_bool(b)
    if isinstance(a, list) or isinstance(b, list):
        la = a if isinstance(a, list) else [a]
        lb = b if isinstance(b, list) else [b]
        return '\n'.join(ps_str(x) for x in la).casefold() == '\n'.join(ps_str(x) for x in lb).casefold()
    na, nb = to_number(a), to_number(b)
    if na is not None and nb is not None:
        return na == nb
    return ps_str(a).casefold() == ps_str(b).casefold()


def uint32(v):
    n = to_number(v)
    if n is None:
        return v
    n = int(n)
    if -2147483648 <= n < 0:
        n += 4294967296
    return n


def min_update_ok(cond, build, ubr):
    """Test-PlMinUpdate: a listed build needs that revision; an unlisted older build never got the update."""
    entries = cond.get('builds') or []
    newest = max((int(e.get('build', 0)) for e in entries), default=0)
    if build > newest:
        return True
    for e in entries:
        if int(e.get('build', 0)) == build:
            return ubr >= int(e.get('ubr', 0))
    return False


def pick_rule(rules, os):
    """Select-PlRule: the first rule whose build window, edition and update conditions match."""
    for r in rules or []:
        if r.get('minBuild') is not None and os['build'] < int(r['minBuild']):
            continue
        if r.get('maxBuild') is not None and os['build'] > int(r['maxBuild']):
            continue
        fams = r.get('families') or []
        if fams and os['family'] not in fams:
            continue
        if os['family'] in (r.get('notFamilies') or []):
            continue
        if r.get('minUpdate') is not None and not min_update_ok(r['minUpdate'], os['build'], os.get('ubr', 0)):
            continue
        return r
    return None


def select_rule(rules, field, fallback, os):
    r = pick_rule(rules, os)
    return fallback if r is None else r.get(field)


def target_rec(t, os):
    """Get-PlTargetRec: recRules give the recommended value where it depends on the release."""
    r = pick_rule(t.get('recRules'), os)
    return t.get('rec') if r is None else r.get('rec')


def target_ok(t, os):
    """Get-PlTargetOk: the accepted values of the matching recRules rule, else the target's own."""
    r = pick_rule(t.get('recRules'), os)
    return (t.get('ok') or []) if r is None else (r.get('ok') or [])


def target_default(t, os):
    if t.get('defRules') is not None:
        return select_rule(t['defRules'], 'def', t.get('def'), os)
    return t.get('def')


def target_eff(t, os):
    if t.get('effRules') is not None:
        return select_rule(t['effRules'], 'eff', t.get('eff'), os)
    return t.get('eff')


SCALAR_KINDS = ('MpPref', 'Smb', 'NetProto', 'SecPol', 'EventLog', 'Audit', 'FwProfile')


def default_effective(t, os):
    """Port of Get-PlDefaultEffective."""
    k = t['kind']
    d = target_default(t, os)
    if k == 'Registry':
        return target_eff(t, os) if d is None else d
    if k == 'Service':
        return None if d is None else f(d, 'start')
    if k == 'MpAsr':
        return int(t.get('eff') or 0)
    if k == 'FwProfile':
        return fw_effective(t['prop'], d)
    return d


def fw_effective(prop, v):
    v = ps_str(v)
    if v and v != 'NotConfigured':
        return v
    return FW_DEFAULTS.get(prop, v)


def effective_value(t, s, os):
    k = t['kind']
    ex = bool(f(s, 'Exists', False))
    if k == 'Registry':
        return f(s, 'Data') if ex else target_eff(t, os)
    if k == 'Service':
        return f(s, 'Start') if ex else None
    if k == 'MpAsr':
        return int(f(s, 'Action')) if ex else int(t.get('eff') or 0)
    if k == 'FwProfile':
        e = f(s, 'Effective')
        if e is None:
            e = fw_effective(t['prop'], f(s, 'Local'))
        return e
    if k in ('Feature', 'Appx'):
        return f(s, 'State') if ex else None
    if k == 'LocalUser' and t.get('prop') == 'PasswordRequired':
        return f(s, 'PasswordRequired') if ex else None
    if k in ('LocalUser', 'Task', 'FwRule'):
        return f(s, 'Enabled') if ex else None
    return f(s, 'Value')


def flag_list_meets(value, wanted):
    """Test-PlFlagListMeets: every wanted name=value is there, in any order; more flags are allowed."""
    have = {}
    for part in value.split(','):
        f = part.split('=')
        if len(f) != 2:
            if part.strip():
                return False
            continue
        k, v = f[0].strip().casefold(), f[1].strip().casefold()
        if have.get(k, v) != v:
            return False
        have[k] = v
    for part in wanted.split(','):
        m = re.match(r'^\s*([A-Za-z]+)\s*=\s*([0-9]+)\s*$', part)
        if not m or have.get(m.group(1).casefold()) != m.group(2):
            return False
    return True


def reg_type_fits(t, s):
    """Test-PlRegTypeFits: REG_SZ and REG_EXPAND_SZ count as one type; a state without a type is not judged."""
    if t['kind'] != 'Registry' or not f(s, 'Exists', False) or not f(s, 'Type'):
        return True
    have, want = f(s, 'Type'), t.get('type') or 'DWord'
    text = ('String', 'ExpandString')
    return have == want or (have in text and want in text)


def target_pass(t, s, os, fns):
    k = t['kind']
    ex = bool(f(s, 'Exists', False))
    if k in ('Service', 'Feature'):
        if not ex:
            return 'Pass' if t.get('absentOk') else 'Fail'
        ok = [x.casefold() for x in target_ok(t, os)]
        if k == 'Feature':
            return 'Pass' if ps_str(f(s, 'State')).casefold() in ok else 'Fail'
        if ps_str(f(s, 'Start')).casefold() not in ok:
            return 'Fail'
        oks = [x.casefold() for x in (t.get('okStatus') or [])]
        if oks and ps_str(f(s, 'Status')).casefold() not in oks:
            return 'Fail'
        return 'Pass'
    cmp = t.get('cmp', 'eq')
    if cmp == 'absent':
        return 'Fail' if ex else 'Pass'
    if k == 'Registry' and not ex and t.get('requireSet'):
        return t.get('absentStatus', 'Fail')
    value = effective_value(t, s, os)
    if cmp == 'empty':
        if value is None:
            return 'Pass'
        vv = value if isinstance(value, list) else [value]
        return 'Pass' if ''.join(ps_str(x) for x in vv).strip() == '' else 'Fail'
    if value is None:
        return t.get('absentStatus', 'Warn')
    rec = target_rec(t, os)
    ok = target_ok(t, os)
    passed = False
    if cmp == 'eq':
        passed = value_equal(value, rec)
    elif cmp == 'in':
        passed = any(value_equal(value, o) for o in ok)
    elif cmp == 'eqns':
        passed = re.sub(r'\s', '', ps_str(value)).casefold() == re.sub(r'\s', '', ps_str(rec)).casefold()
        passed = passed or flag_list_meets(re.sub(r'\s', '', ps_str(value)), re.sub(r'\s', '', ps_str(rec)))
    elif cmp in ('ge', 'le', 'range'):
        n = to_number(value)
        if n is not None:
            if cmp == 'ge':
                if k == 'SecPol' and t.get('key') == 'LockoutDuration' and n <= 0:
                    n = 100000   # until an administrator unlocks it, longer than any number of minutes
                passed = n >= to_number(ok[0] if ok else rec)
            elif cmp == 'le':
                passed = n <= to_number(ok[0] if ok else rec)
            else:
                passed = to_number(ok[0]) <= n <= to_number(ok[1])
    elif cmp == 'bits':
        v = int(uint32(value))
        r = int(rec)
        passed = (v & r) == r
    elif cmp == 'fn':
        passed = bool(fns[t['fn']](value))
    if not passed:
        return 'Fail'
    return 'Pass' if reg_type_fits(t, s) else 'Warn'


def desired_state(t, mode, os):
    k = t['kind']
    if t.get('readonly'):
        return None
    if mode == 'Recommended':
        val = target_rec(t, os)
    elif mode == 'Off':
        if 'off' not in t:
            return None
        val = t['off']
    else:
        if t.get('noDefault'):
            return None
        val = target_default(t, os)
        if val is None and k not in ('Registry', 'MpAsr'):
            return None
    if k == 'Registry':
        if val is None:
            return {'Exists': False, 'Type': None, 'Data': None}
        return {'Exists': True, 'Type': t.get('type', 'DWord'), 'Data': val}
    if k == 'Service':
        if val is None:
            return None
        return {'Exists': True, 'Start': f(val, 'start'), 'Status': f(val, 'status')}
    if k == 'MpAsr':
        if val is None:
            return {'Exists': False, 'Action': None}
        return {'Exists': True, 'Action': int(val)}
    if k == 'FwProfile':
        return {'Exists': True, 'Local': ps_str(val), 'Effective': None}
    if k in ('Feature', 'Appx'):
        return {'Exists': True, 'State': ps_str(val)}
    if k == 'LocalUser' and t.get('prop') == 'PasswordRequired':
        return {'Exists': True, 'PasswordRequired': to_bool(val)}
    if k in ('LocalUser', 'Task', 'FwRule'):
        return {'Exists': True, 'Enabled': to_bool(val)}
    return {'Exists': True, 'Value': val}


def state_equal(t, a, b):
    if a is None or b is None:
        return False
    k = t['kind']
    ea = bool(f(a, 'Exists', False))
    eb = bool(f(b, 'Exists', True))
    if k == 'Registry':
        if not ea and not eb:
            return True
        if ea != eb:
            return False
        ta, tb = ps_str(f(a, 'Type')), ps_str(f(b, 'Type'))
        if ta.casefold() != tb.casefold():
            return False
        da, db = f(a, 'Data'), f(b, 'Data')
        if ta == 'DWord':
            da, db = uint32(da), uint32(db)
        if ta in ('String', 'ExpandString', 'Binary'):
            return ps_str(da) == ps_str(db)
        if ta == 'MultiString':
            return '\n'.join(ps_str(x) for x in (da or [])) == '\n'.join(ps_str(x) for x in (db or []))
        return value_equal(da, db)
    if k == 'Service':
        if not ea:
            return False
        sb, stb = ps_str(f(b, 'Start')), ps_str(f(b, 'Status'))
        if sb and sb.casefold() != ps_str(f(a, 'Start')).casefold():
            return False
        if stb and stb.casefold() != ps_str(f(a, 'Status')).casefold():
            return False
        return True
    if k == 'MpAsr':
        if ea != eb:
            return False
        if not ea:
            return True
        return int(f(a, 'Action')) == int(f(b, 'Action'))
    if k == 'FwProfile':
        la, lb = ps_str(f(a, 'Local')), ps_str(f(b, 'Local'))
        if la.casefold() == lb.casefold():
            return True
        if FW_WORLD['legacy']:
            return False
        d = FW_COMPUTER_DEFAULTS.get(t['prop'])
        return lb.casefold() == 'notconfigured' and d is not None and la.casefold() == d.casefold()
    if k == 'Feature':
        sa, sb = ps_str(f(a, 'State')), ps_str(f(b, 'State'))
        sa = 'Disabled' if sa == 'DisabledWithPayloadRemoved' else sa
        sb = 'Disabled' if sb == 'DisabledWithPayloadRemoved' else sb
        return sa.casefold() == sb.casefold()
    if k == 'Appx':
        return ps_str(f(a, 'State')).casefold() == ps_str(f(b, 'State')).casefold()
    if k == 'LocalUser' and t.get('prop') == 'PasswordRequired':
        if not ea:
            return False
        return to_bool(f(a, 'PasswordRequired')) == to_bool(f(b, 'PasswordRequired'))
    if k in ('LocalUser', 'Task', 'FwRule'):
        if not ea:
            return False
        return to_bool(f(a, 'Enabled')) == to_bool(f(b, 'Enabled'))
    return value_equal(f(a, 'Value'), f(b, 'Value'))


# ------------------------------------------------------------------ simulated providers
def reg_roundtrip(typ, data):
    """ConvertFrom-PlRegData (write) followed by ConvertTo-PlRegData (read back)."""
    if typ == 'DWord':
        n = int(float(data)) if isinstance(data, str) else int(data)
        if 2147483647 < n <= 4294967295:
            n -= 4294967296
        if not (-2147483648 <= n <= 2147483647):
            raise ValueError('DWORD out of range %r' % data)
        return n
    if typ == 'QWord':
        return int(data)
    if typ == 'MultiString':
        return [ps_str(x) for x in (data if isinstance(data, list) else ([] if data is None else [data]))]
    if typ == 'Binary':
        base64.b64decode(ps_str(data))
        return ps_str(data)
    if typ in ('String', 'ExpandString'):
        return ps_str(data)
    raise ValueError('unsupported type ' + str(typ))


def fw_cmdlet(prop, value):
    """Set-NetFirewallProfile on the local store: returns the local value afterwards, or raises."""
    if prop == 'LogMaxSizeKilobytes':
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError('-LogMaxSizeKilobytes takes a UInt64, not %r' % (value,))
        if not 1 <= value <= 32767:
            raise ValueError('-LogMaxSizeKilobytes takes 1 to 32767, not %d' % value)
        return str(value)
    names = FW_VALUES[prop]
    hit = [n for n in names if n.casefold() == ps_str(value).casefold()]
    if not hit:
        raise ValueError('-%s does not take %r' % (prop, value))
    if hit[0] == 'NotConfigured' and FW_WORLD['refuses']:
        raise ValueError('NotConfigured is valid only when configuring a Group Policy object')
    return hit[0]


def ps_uint64(text):
    """[uint64]'text' as PowerShell converts it: an empty string is 0, other text must be a number."""
    text = ps_str(text).strip()
    if text == '':
        return 0
    if not re.fullmatch(r'\+?[0-9]+', text):
        raise ValueError('Cannot convert value "%s" to type "System.UInt64"' % text)
    return int(text)


def fw_set(prop, desired):
    """Port of Set-PlFwProfileState: returns the local value afterwards, or raises."""
    v = ps_str(f(desired, 'Local'))
    if FW_WORLD['legacy']:
        # 1.3.1: if ($Prop -eq 'LogMaxSizeKilobytes') { $splat[$Prop] = [uint64]$v } else { $splat[$Prop] = [string]$v }
        return fw_cmdlet(prop, ps_uint64(v) if prop == 'LogMaxSizeKilobytes' else v)
    default = ''
    if v.casefold() == 'notconfigured' and prop in FW_COMPUTER_DEFAULTS:
        default = FW_COMPUTER_DEFAULTS[prop]
    if default and prop in FW_EXPLICIT:
        v, default = default, ''
    if prop == 'LogMaxSizeKilobytes':
        if not re.fullmatch(r'\+?[0-9]+', v) or int(v) < 1:
            raise ValueError("The firewall log size is a number of kilobytes; '%s' is not one." % v)
        return fw_cmdlet(prop, int(v))
    if not v:
        raise ValueError('There is no value to write for the firewall setting %s.' % prop)
    if not default:
        return fw_cmdlet(prop, v)
    try:
        return fw_cmdlet(prop, v)
    except ValueError:
        return fw_cmdlet(prop, default)


SC_START = ('Automatic', 'AutomaticDelayed', 'Manual', 'Disabled', 'Boot', 'System')


def _intlike(v):
    """What a PowerShell [int] or [long] cast takes: a whole number, a boolean, or text that is one."""
    if isinstance(v, bool) or isinstance(v, int):
        return True
    if isinstance(v, float):
        return v.is_integer()
    return isinstance(v, str) and re.fullmatch(r'\s*[+-]?[0-9]+\s*', v) is not None


def setter_takes(t, desired):
    """I16: raises when the setter of this kind (src/30_providers.ps1) could not pass the value on. Each rule
    is the conversion or the parameter type of that setter; a value from the catalog (rec, def, off) or from a
    recorded state that breaks one would fail on Windows only, which is how the firewall log size was missed."""
    k = t['kind']
    if k == 'Service':
        start, status = ps_str(f(desired, 'Start')), ps_str(f(desired, 'Status'))
        if start and start not in SC_START:
            raise ValueError("Unsupported start type '%s'" % start)
        if status not in ('', 'Running', 'Stopped'):
            raise ValueError("Set-PlServiceState acts on Running and Stopped, not '%s'" % status)
    elif k == 'MpAsr':
        if f(desired, 'Exists', True) and (not _intlike(f(desired, 'Action')) or int(f(desired, 'Action')) not in (0, 1, 2, 6)):
            raise ValueError('Unsupported ASR action value %r' % (f(desired, 'Action'),))
    elif k == 'Feature':
        if ps_str(f(desired, 'State')) not in ('Enabled', 'Disabled', 'DisabledWithPayloadRemoved'):
            raise ValueError('not a feature state: %r' % (f(desired, 'State'),))
    elif k == 'Appx':
        if ps_str(f(desired, 'State')) != 'Absent':
            raise ValueError('Palisade cannot reinstall an app package')
    elif k == 'Audit':
        if not _intlike(f(desired, 'Value')) or not 0 <= int(f(desired, 'Value')) <= 3:
            raise ValueError('audit value must be 0 to 3, not %r' % (f(desired, 'Value'),))
    elif k == 'SecPol' or (k == 'EventLog' and t.get('prop') != 'Enabled'):
        if not _intlike(f(desired, 'Value')):
            raise ValueError('[int] or [long] cannot convert %r' % (f(desired, 'Value'),))
    elif k == 'NetProto':
        if ps_str(f(desired, 'Value')) not in {'SourceRoutingBehavior': ('Forward', 'DontForward', 'Drop'), 'IcmpRedirects': ('Enabled', 'Disabled')}.get(ps_str(t.get('prop')), ()):
            raise ValueError('%r is no value of %s' % (f(desired, 'Value'), t.get('prop')))
    elif k == 'Smb' or (k == 'MpPref' and ps_str(t.get('name')).startswith('Disable')):
        v = f(desired, 'Value')
        if not (isinstance(v, bool) or (isinstance(v, int) and v in (0, 1))):
            raise ValueError('a Boolean parameter does not take %r' % (v,))
    elif k == 'MpPref':
        v = f(desired, 'Value')
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError('an enumeration or number parameter of Set-MpPreference does not take %r' % (v,))


def readback(t, desired, os, prior=None, check=True):
    """What Get-PlTargetState returns after Set-PlTargetState(desired) succeeds. check=False builds a state
    without asking whether Palisade could write it (a stock system has states Palisade cannot produce)."""
    k = t['kind']
    if check:
        setter_takes(t, desired)
        SETTER_CHECKS[0] += 1
    if k == 'Registry':
        if not desired['Exists']:
            return {'Exists': False, 'KeyExists': True, 'Type': None, 'Data': None}
        return {'Exists': True, 'KeyExists': True, 'Type': desired['Type'], 'Data': reg_roundtrip(desired['Type'], desired['Data'])}
    if k == 'Service':
        status = desired.get('Status') or (prior or {}).get('Status') or 'Stopped'
        start = desired.get('Start') or (prior or {}).get('Start')
        return {'Exists': True, 'Start': start, 'Status': status}
    if k == 'MpAsr':
        if not desired['Exists']:
            return {'Exists': False, 'Action': None}
        return {'Exists': True, 'Action': int(desired['Action'])}
    if k == 'FwProfile':
        local = fw_set(t['prop'], desired)
        return {'Exists': True, 'Local': local, 'Effective': fw_effective(t['prop'], local)}
    if k == 'Feature':
        s = desired['State']
        return {'Exists': True, 'State': s}
    if k == 'Appx':
        return {'Exists': True, 'State': desired['State']}
    if k == 'LocalUser' and t.get('prop') == 'PasswordRequired':
        # Set-PlLocalUserState -Prop PasswordRequired: net user /passwordreq; the account stays enabled.
        return {'Exists': True, 'Enabled': True, 'Name': 'x', 'Sid': 'S-1-5-21-1-2-3-%s' % t['rid'], 'PasswordRequired': bool(desired['PasswordRequired'])}
    if k == 'LocalUser':
        return {'Exists': True, 'Enabled': bool(desired['Enabled']), 'Name': 'x', 'Sid': 'S-1-5-21-1-2-3-%s' % t['rid']}
    if k in ('Task', 'FwRule'):
        return {'Exists': True, 'Enabled': bool(desired['Enabled'])}
    if k == 'Audit':
        return {'Exists': True, 'Value': int(desired['Value'])}
    if k in ('SecPol', 'EventLog'):
        v = desired['Value']
        n = to_number(v)
        return {'Exists': True, 'Value': int(n) if n is not None and float(n).is_integer() else v}
    if k in ('MpPref', 'Smb', 'NetProto'):
        v = desired['Value']
        if isinstance(v, bool) or v is None:
            return {'Exists': True, 'Value': v}
        if isinstance(v, list):
            return {'Exists': True, 'Value': [ps_str(x) for x in v]}
        if isinstance(v, (int, float)):
            return {'Exists': True, 'Value': int(v)}
        return {'Exists': True, 'Value': v}
    raise ValueError('no readback for ' + k)


def fw_invariants(checks, os, legacy):
    """I15. Returns a list of (class, text) problems; legacy runs the 1.3.1 setter, comparison and catalog."""
    bad = []
    targets = {}
    for ch in checks:
        for t in check_targets(ch):
            if t['kind'] == 'FwProfile' and not t.get('readonly'):
                targets.setdefault((t['profile'], t['prop']), (ch['id'], t))
    FW_WORLD['legacy'] = legacy
    try:
        for refuses in (False, True):
            FW_WORLD['refuses'] = refuses
            for (profile, prop), (cid, t0) in sorted(targets.items()):
                t = dict(t0)
                if legacy:
                    t['def'] = 'NotConfigured'
                where = '%s: %s %s, local store %s NotConfigured' % (cid, profile, prop, 'refuses' if refuses else 'takes')
                documented = FW_COMPUTER_DEFAULTS[prop]
                if prop == 'LogMaxSizeKilobytes':
                    held = ['4096', '1024', '16384', '32767']
                    stock = ['4096']
                else:
                    held = list(FW_VALUES[prop])
                    stock = sorted(set(['NotConfigured', documented]))
                rec = desired_state(t, 'Recommended', os)
                dflt = desired_state(t, 'Default', os)

                def state_of(local):
                    return {'Exists': True, 'Local': local, 'Effective': fw_effective(prop, local)}

                def apply(before, want, what):
                    """Invoke-PlPlan for one item: nothing is written when the state is already there."""
                    FW_CHECKED[0] += 1
                    if state_equal(t, before, want):
                        if ps_str(want['Local']).casefold() != 'notconfigured' and ps_str(before['Local']).casefold() != ps_str(want['Local']).casefold():
                            bad.append(('skip', '%s: %s from %s is taken as done although %s was asked for' % (where, what, before['Local'], want['Local'])))
                        return before
                    try:
                        after = readback(t, want, os, prior=before)
                    except ValueError as e:
                        bad.append(('write', '%s: %s from %s to %s cannot be written: %s' % (where, what, before['Local'], want['Local'], e)))
                        return None
                    if not state_equal(t, after, want):
                        bad.append(('readback', '%s: %s to %s reads back %s (reported as not effective)' % (where, what, want['Local'], after['Local'])))
                    if fw_effective(prop, after['Local']) != fw_effective(prop, want['Local']):
                        bad.append(('effect', '%s: %s to %s leaves %s in force' % (where, what, want['Local'], fw_effective(prop, after['Local']))))
                    return after

                for cur in held:
                    before = state_of(cur)
                    if rec is not None and target_pass(t, before, os, FNS) != 'Pass':
                        after = apply(before, rec, 'Recommended')
                        if after is not None and target_pass(t, after, os, FNS) != 'Pass':
                            bad.append(('harden', '%s: Recommended from %s does not pass afterwards' % (where, cur)))
                    if dflt is not None:
                        apply(before, dflt, 'Default')
                    for recorded in held:
                        # Restore writes a recorded "before", replay a recorded "after": any value the store held.
                        apply(before, state_of(recorded), 'restore or replay')
                if dflt is not None:
                    if prop in FW_EXPLICIT and ps_str(dflt['Local']).casefold() == 'notconfigured':
                        bad.append(('default', '%s: Revert to defaults writes NotConfigured for %s' % (where, prop)))
                    for st in stock:
                        if state_equal(t, state_of(st), dflt):
                            continue
                        if st == FW_STOCK_SEEN.get(prop, 'NotConfigured'):
                            bad.append(('default', '%s: Revert to defaults plans a change on a clean install (local %s, default %s)' % (where, st, dflt['Local'])))
                        elif ps_str(dflt['Local']) != documented:
                            bad.append(('default', '%s: Revert to defaults would change a clean install from %s to %s, which is not the documented default' % (where, st, dflt['Local'])))
    finally:
        FW_WORLD['legacy'] = False
        FW_WORLD['refuses'] = False
    return bad


def absent_state(t, os):
    """A stock system: policy values absent; other kinds at their Windows default if known."""
    k = t['kind']
    if k == 'Registry':
        return {'Exists': False, 'KeyExists': False, 'Type': None, 'Data': None}
    if k == 'MpAsr':
        return {'Exists': False, 'Action': None}
    d = desired_state(dict(t, readonly=False, noDefault=False), 'Default', os)
    if d is None:
        return None
    return readback(t, d, os, check=False)


def kerb_aes_only(v):
    v = int(uint32(v))
    return (v & 0x7) == 0 and (v & 0x18) != 0


def trusted_hosts_named(v):
    # 1.35.0, R-549: "*" as an entry of the list is every computer (WindowsRemoteManagement.adml); a pattern is not.
    return '*' not in [x.strip() for x in ps_str(v).split(',')]


def channel_binding_on(v):
    # 1.35.0, R-549: only the word None turns the check of the channel off.
    return ps_str(v).strip().casefold() != 'none'


FNS = {'Test-PlKerbAesOnly': kerb_aes_only, 'Test-PlTrustedHostsNamed': trusted_hosts_named, 'Test-PlChannelBindingOn': channel_binding_on}


def journal_roundtrip(state):
    return json.loads(json.dumps(state))


# ------------------------------------------------------------------ applicability
def applies(check, os):
    a = check.get('applies')
    if not a:
        return True
    # On Windows 10 the win10 entry stands for the conditions on the release. A policy it names is taken as there.
    if a.get('win10') and os['build'] < 22000:
        a = dict({k: v for k, v in a.items() if k not in ('minBuild', 'maxBuild', 'minUbr', 'minUpdate')}, **a['win10'])
    if a.get('minBuild') is not None and os['build'] < a['minBuild']:
        return False
    # minUbr: an update of the release minBuild names. The PowerShell replays run as build x.TEST_UBR.
    if a.get('minUbr') is not None and os['build'] == a['minBuild'] and os.get('ubr', TEST_UBR) < a['minUbr']:
        return False
    if a.get('maxBuild') is not None and os['build'] > a['maxBuild']:
        return False
    fams = a.get('families') or []
    if fams and os['family'] not in fams:
        return False
    if os['family'] in (a.get('notFamilies') or []):
        return False
    if a.get('minUpdate') is not None and not min_update_ok(a['minUpdate'], os['build'], os.get('ubr', 0)):
        return False
    if a.get('domainJoined') and not os['domain']:
        return False
    if a.get('managed') and not (os['domain'] or os['mdm'] or os.get('entra')):
        return False
    if a.get('joined') and not (os['domain'] or os.get('entra')):
        return False
    if a.get('defender') and not os['defender']:
        return False
    if a.get('windowsFirewall') and not os['winfw']:
        return False
    return True


def check_targets(check):
    if check.get('targetsFn') == 'Get-PlNetbiosTargets':
        base = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces'
        return [{'kind': 'Registry', 'path': base + '\\Tcpip_{0}', 'name': 'NetbiosOptions', 'type': 'DWord', 'rec': 2, 'def': 0, 'eff': 0, 'cmp': 'eq'}]
    if check.get('targetsFn') == 'Get-PlPwReqTargets':
        # One target per enabled local account (src/40_eval.ps1), here one account.
        return [{'kind': 'LocalUser', 'rid': 1001, 'prop': 'PasswordRequired', 'account': 'x', 'rec': True, 'def': True, 'cmp': 'eq'}]
    return check.get('targets', [])


# ------------------------------------------------------------------ invariants
def cmp_consistency(cid, t):
    k = t['kind']
    if k in ('Service', 'Feature'):
        rec = t.get('rec')
        if k == 'Service':
            if t.get('readonly'):
                return
            start = f(rec, 'start')
            if start and start.casefold() not in [x.casefold() for x in t.get('ok', [])]:
                problem(cid, 'service %s: rec start %s not in ok %s' % (t['name'], start, t.get('ok')))
            st = f(rec, 'status')
            if st and t.get('okStatus') and st not in t['okStatus']:
                problem(cid, 'service %s: rec status not in okStatus' % t['name'])
        else:
            if rec not in t.get('ok', []):
                problem(cid, 'feature %s: rec %s not in ok' % (t['name'], rec))
        return
    cmp = t.get('cmp', 'eq')
    rec = t.get('rec')
    ok = t.get('ok') or []
    if cmp == 'in' and rec is not None and not any(value_equal(rec, o) for o in ok):
        problem(cid, '%s: cmp in, rec %r not in ok %r' % (label(t), rec, ok))
    if cmp in ('ge', 'le') and ok and rec is not None:
        if (cmp == 'ge' and to_number(rec) < to_number(ok[0])) or (cmp == 'le' and to_number(rec) > to_number(ok[0])):
            problem(cid, '%s: rec %r on wrong side of %s %r' % (label(t), rec, cmp, ok[0]))
    if cmp == 'range':
        if len(ok) != 2 or (rec is not None and not (to_number(ok[0]) <= to_number(rec) <= to_number(ok[1]))):
            problem(cid, '%s: rec %r outside range %r' % (label(t), rec, ok))
    if cmp == 'absent' and rec is not None:
        problem(cid, '%s: cmp absent but rec %r' % (label(t), rec))
    if cmp == 'empty' and rec not in (None, '', []):
        problem(cid, '%s: cmp empty but rec %r' % (label(t), rec))
    if cmp == 'bits' and (rec is None or int(rec) <= 0):
        problem(cid, '%s: bits needs positive rec' % label(t))


def label(t):
    k = t['kind']
    for key in ('path', 'name', 'id', 'prop', 'key', 'log', 'guid', 'rid'):
        if key in t:
            return '%s %s%s' % (k, t.get('path', '') + '\\' if key == 'path' else '', t.get('name', t[key]) if key == 'path' else t[key])
    return k


def main():
    os_variants = []
    for b, fam, dom, dfn, wfw in itertools.product(BUILDS, FAMILIES, (False, True), (True, False), (True, False)):
        # Windows 11 has one LTSC release, 24H2 (Enterprise LTSC 2024 and IoT Enterprise LTSC 2024).
        if fam == 'LTSC' and b >= 22000 and b != 26100:
            continue
        # A release twice where updates brought settings (minUpdate, minUbr): before them and at a current revision.
        for ubr in (UBRS.get(b) or [99999]):
            os_variants.append({'build': b, 'ubr': ubr, 'family': fam, 'domain': dom, 'defender': dfn, 'winfw': wfw, 'mdm': False})
    checks = CAT['checks']
    stock = {}
    combos = 0
    toggles_bad = []
    for ch in checks:
        cid = ch['id']
        if ch.get('toggle') and not ch.get('targets') and not ch.get('targetsFn'):
            problem(cid, 'toggle without targets')
        for t in check_targets(ch):
            cmp_consistency(cid, t)
            for r in t.get('recRules') or []:
                cmp_consistency(cid, dict(t, rec=r.get('rec'), ok=r.get('ok', t.get('ok'))))
        applicable_somewhere = False
        for os in os_variants:
            if not applies(ch, os):
                continue
            applicable_somewhere = True
            targets = check_targets(ch)
            hardenable = False
            can_on = False
            can_off = False
            for t in targets:
                combos += 1
                rec = desired_state(t, 'Recommended', os)
                if rec is None:
                    if not t.get('readonly'):
                        problem(cid, '%s: no Recommended state' % label(t))
                    continue
                hardenable = True
                can_on = True
                try:
                    rb = readback(t, rec, os)
                except Exception as e:
                    problem(cid, '%s: Recommended value cannot be written: %s' % (label(t), e))
                    continue
                st = target_pass(t, rb, os, FNS)
                if st != 'Pass':
                    problem(cid, '%s (build %s %s): applying Recommended leaves status %s' % (label(t), os['build'], os['family'], st))
                if not state_equal(t, rb, rec):
                    problem(cid, '%s: read-back of Recommended does not equal requested (would report NotEffective)' % label(t))
                if not state_equal(t, journal_roundtrip(rb), journal_roundtrip(rec)):
                    problem(cid, '%s: journal round-trip breaks equality' % label(t))
                d = desired_state(t, 'Default', os)
                if d is not None:
                    can_off = True
                    try:
                        drb = readback(t, d, os, prior=rb)
                        if not state_equal(t, drb, d):
                            problem(cid, '%s: read-back of Default does not equal requested' % label(t))
                        cur = effective_value(t, drb, os)
                        dv = default_effective(t, os)
                        if dv is not None and cur is not None and not value_equal(cur, dv):
                            problem(cid, '%s: system at Windows default would show "Changed" in Vs default (current %r vs default %r)' % (label(t), cur, dv))
                    except Exception as e:
                        problem(cid, '%s: Default value cannot be written: %s' % (label(t), e))
                for mode in ('Recommended', 'Default', 'Off'):
                    ds = desired_state(t, mode, os)
                    if ds is None:
                        continue
                    if t['kind'] in SCALAR_KINDS and not f(ds, 'Exists', True):
                        problem(cid, '%s: %s state is "not present" for a scalar kind (I9)' % (label(t), mode))
                        continue
                    try:
                        ev = ds
                        if t['kind'] == 'Service' and not ps_str(f(ds, 'Status')):
                            ev = {'Exists': f(ds, 'Exists', True), 'Start': f(ds, 'Start'), 'Status': f(rb, 'Status')}
                        direct = target_pass(t, ev, os, FNS)
                        back = target_pass(t, readback(t, ds, os, prior=rb), os, FNS)
                    except Exception as e:
                        problem(cid, '%s: %s state cannot be evaluated: %s' % (label(t), mode, e))
                        continue
                    if direct != back:
                        problem(cid, '%s: %s state evaluates %s as a plan item but %s after it is written (I10)' % (label(t), mode, direct, back))
                o = desired_state(t, 'Off', os)
                if o is not None:
                    can_off = True
                    orb = readback(t, o, os, prior=rb)
                    if target_pass(t, orb, os, FNS) == 'Pass':
                        problem(cid, '%s: Off state still passes the check' % label(t))
                ab = absent_state(t, os)
                if ab is not None:
                    stock.setdefault(cid, set()).add(target_pass(t, ab, os, FNS))
                if ab is not None and target_pass(t, ab, os, FNS) != 'Pass' and not (t['kind'] in SCALAR_KINDS and not f(ab, 'Exists', True)):
                    ROUNDTRIPS[0] += 1
                    hard = readback(t, rec, os, prior=ab)
                    before = journal_roundtrip(ab)
                    ev = before
                    if t['kind'] == 'Service' and not ps_str(f(before, 'Status')):
                        ev = {'Exists': f(before, 'Exists', True), 'Start': f(before, 'Start'), 'Status': f(hard, 'Status')}
                    if not (target_pass(t, hard, os, FNS) == 'Pass' and target_pass(t, ev, os, FNS) != 'Pass'):
                        problem(cid, '%s: restoring the stock state is not flagged as lowering protection (I12)' % label(t))
                    try:
                        if t['kind'] == 'Appx' and ps_str(f(before, 'State')) != 'Absent':
                            # New-PlPlanFromJournal rules this restore out (app packages cannot be reinstalled),
                            # so nothing is written and the state stays as hardened.
                            restored = hard
                        else:
                            restored = readback(t, before, os, prior=hard)
                            if not state_equal(t, restored, before):
                                problem(cid, '%s: restore does not read back as the journaled BEFORE state (I12)' % label(t))
                        replayed = readback(t, journal_roundtrip(hard), os, prior=restored)
                        if target_pass(t, replayed, os, FNS) != 'Pass':
                            problem(cid, '%s: replaying the journaled AFTER state does not pass (I12)' % label(t))
                    except Exception as e:
                        problem(cid, '%s: restore/replay cannot be written: %s (I12)' % (label(t), e))
                if ch.get('cat') == 'MSB' and t['kind'] == 'Registry':
                    if cid in MSB_ABSENT_PASSES:
                        if t.get('requireSet') or target_pass(t, {'Exists': False, 'KeyExists': False, 'Type': None, 'Data': None}, os, FNS) != 'Pass':
                            problem(cid, '%s: a value that Microsoft removes does not pass when it is absent (I11)' % label(t))
                    elif not t.get('requireSet'):
                        problem(cid, '%s: generated baseline target without requireSet (I11)' % label(t))
                    elif target_pass(t, {'Exists': False, 'KeyExists': False, 'Type': None, 'Data': None}, os, FNS) == 'Pass':
                        problem(cid, '%s: absent value passes a generated baseline target (I11)' % label(t))
            if ch.get('profiles') and not hardenable:
                problem(cid, 'in profile %s but nothing to harden on build %s %s' % (ch['profiles'], os['build'], os['family']))
            if ch.get('toggle') and targets and not (can_on and can_off):
                toggles_bad.append((cid, ch['toggle'], os['build'], os['family']))
        if not applicable_somewhere:
            problem(cid, 'applies to no tested OS variant')
        # I13 side effects
        does, eff, basis, refs = ch.get('does', ''), ch.get('effects', ''), ch.get('effBasis'), ch.get('effRefs', [])
        if len(does) < 25 or len(eff) < 15:
            problem(cid, 'missing or too short what-it-does / side-effects text (I13)')
        if basis not in ('VERIFIED', 'INFERENCE') or (basis == 'VERIFIED' and not refs) or any(not r.startswith('https://') for r in refs):
            problem(cid, 'side effects without a valid basis or source (I13)')
        tip = join_tip(does, eff, '' if ch.get('quietNote') else ch.get('impactNote', ''))
        if not tip.startswith('What it does: ') or 'Side effects: ' + eff not in tip:
            problem(cid, 'tooltip does not lead with what it does and its side effects (I13)')
        NOTED[0] += 1
    # I14 shipped profiles
    sys.path.insert(0, str(ROOT / 'tools'))
    import profiles_src
    index = {c['id'].upper(): c for c in checks}
    shipped = json.loads((ROOT / 'gen' / 'profiles.json').read_text(encoding='ascii'))
    for sp in shipped:
        pid, data = sp['id'], sp['profile']
        for e in profiles_src.validate(data, index):
            problem('profile ' + pid, e + ' (I14)')
        planned = 0
        for cid, mode in profiles_src.resolve(data, CAT, index):
            ch = index[cid.upper()]
            ok_somewhere = False
            for os in os_variants:
                if not applies(ch, os):
                    continue
                for t in check_targets(ch):
                    if t.get('readonly'):
                        continue
                    d = desired_state(t, mode, os)
                    if d is None:
                        continue
                    ok_somewhere = True
                    ab = absent_state(t, os)
                    if ab is not None and not state_equal(t, ab, d) and (mode != 'Recommended' or target_pass(t, ab, os, FNS) != 'Pass'):
                        planned += 1
            if not ok_somewhere:
                problem('profile ' + pid, '%s has no %s state on any tested OS variant (I14)' % (cid, mode))
        if planned == 0:
            problem('profile ' + pid, 'plans no change on a stock system (I14)')
        PROFILES[0] += 1
    # I16 seeds: each rule of setter_takes must refuse a value its setter could not pass on, and take a good one.
    seeds = [
        ({'kind': 'MpPref', 'name': 'PUAProtection'}, {'Exists': True, 'Value': 'NotConfigured'}, {'Exists': True, 'Value': 1}),
        ({'kind': 'MpPref', 'name': 'PUAProtection'}, {'Exists': True, 'Value': True}, {'Exists': True, 'Value': 0}),
        ({'kind': 'MpPref', 'name': 'DisableRealtimeMonitoring'}, {'Exists': True, 'Value': 'off'}, {'Exists': True, 'Value': False}),
        ({'kind': 'Smb', 'side': 'Client', 'prop': 'BlockNTLM'}, {'Exists': True, 'Value': 'yes'}, {'Exists': True, 'Value': True}),
        ({'kind': 'NetProto', 'family': 'IPv6', 'prop': 'SourceRoutingBehavior'}, {'Exists': True, 'Value': 'Discard'}, {'Exists': True, 'Value': 'Drop'}),
        ({'kind': 'SecPol', 'key': 'MinimumPasswordLength'}, {'Exists': True, 'Value': 'fourteen'}, {'Exists': True, 'Value': '14'}),
        ({'kind': 'EventLog', 'log': 'Security'}, {'Exists': True, 'Value': '192 MB'}, {'Exists': True, 'Value': 201326592}),
        ({'kind': 'Audit', 'guid': '{0}'}, {'Exists': True, 'Value': 4}, {'Exists': True, 'Value': 3}),
        ({'kind': 'Service', 'name': 'x'}, {'Exists': True, 'Start': 'Auto', 'Status': None}, {'Exists': True, 'Start': 'Automatic', 'Status': 'Running'}),
        ({'kind': 'Service', 'name': 'x'}, {'Exists': True, 'Start': 'Manual', 'Status': 'Paused'}, {'Exists': True, 'Start': 'Manual', 'Status': None}),
        ({'kind': 'MpAsr', 'id': 'x'}, {'Exists': True, 'Action': 5}, {'Exists': True, 'Action': 6}),
        ({'kind': 'Feature', 'name': 'x'}, {'Exists': True, 'State': 'Removed'}, {'Exists': True, 'State': 'Disabled'}),
        ({'kind': 'Appx', 'name': 'x'}, {'Exists': True, 'State': 'Present'}, {'Exists': True, 'State': 'Absent'}),
    ]
    for st, wrong, right in seeds:
        try:
            setter_takes(st, wrong)
            problem('I16', 'seed not caught: %s takes %r' % (st['kind'], wrong))
        except ValueError:
            pass
        try:
            setter_takes(st, right)
        except ValueError as e:
            problem('I16', 'seed: %s refuses the good value %r: %s' % (st['kind'], right, e))
    # I15 firewall profile settings against the documented cmdlet, in both behaviours of the local store.
    fw_os = next(o for o in os_variants if o['winfw'])
    for cls, text in fw_invariants(checks, fw_os, legacy=False):
        problem('I15 ' + cls, text)
    FW_FIXED[0] = FW_CHECKED[0]
    old_classes = sorted(set(cls for cls, text in fw_invariants(checks, fw_os, legacy=True)))
    if 'write' not in old_classes or 'default' not in old_classes:
        problem('I15', 'the 1.3.1 firewall setter and catalog defaults should fail to write and plan changes on a clean install; they failed in %s' % old_classes)
    FW_LEGACY[0] = ', '.join(old_classes)
    ess = {c['id'] for c in checks if 'Essential' in c.get('profiles', [])}
    strict = {c['id'] for c in checks if 'Strict' in c.get('profiles', [])}
    if not ess <= strict:
        problem('profiles', 'Essential not subset of Strict: %s' % sorted(ess - strict))
    one_way = sorted(set((c, t) for c, t, b, fam in toggles_bad))
    for c, t in one_way:
        notes.append('one-way toggle (cannot be switched off from Palisade): %s "%s"' % (c, t))
    failing_stock = sorted(c for c, s in stock.items() if 'Fail' in s)
    uniq = sorted(set(problems))
    print('combination harness: %d checks, %d OS variants, %d target x OS combinations evaluated, %d harden/restore/replay round trips, %d side-effect notes, %d profiles' % (len(checks), len(os_variants), combos, ROUNDTRIPS[0], NOTED[0], PROFILES[0]))
    print('setter types (I16): %d simulated writes checked against what each setter converts to; %d seeded wrong values refused' % (SETTER_CHECKS[0], len(seeds)))
    print('firewall profile settings (I15): %d plan items from every local value, local store taking and refusing NotConfigured; the 1.3.1 setter and defaults fail in: %s' % (FW_FIXED[0], FW_LEGACY[0]))
    print('stock-system failures (policy absent / Windows default): %d checks' % len(failing_stock))
    for n in notes:
        print('NOTE ' + n)
    for p in uniq:
        print('PROBLEM ' + p)
    print('%d problem(s)' % len(uniq))
    if '--stock' in sys.argv:
        print('\n'.join(failing_stock))
    sys.exit(1 if uniq else 0)


if __name__ == '__main__':
    main()
