#!/usr/bin/env python3
"""
Combination harness for the command line, plan ticking, journal selection, inventory specs, features on
demand and profiles: Python ports of the pure PowerShell logic, run over every combination that matters,
with invariants that must hold for all of them.

Two port sets live here:
  fixed   mirrors src/ as it is now (1.3.1). Every invariant must hold: 0 problems.
  legacy  mirrors 1.3.0 as shipped. It must FAIL, in exactly the invariant classes of the bugs fixed in
          1.3.1 (R-34 to R-41), so the harness is known to catch them and keeps catching them.
On top of that, named mutants (one seeded defect each in the fixed ports) must each be killed.

Ports (keep in step with src/):
  given_from / run_mode   Get-PlRunMode                       10_core.ps1
  main_outcome            the command-line part of 90_main.ps1 and Invoke-PlCliApply's exit code
  select_items            Select-PlPlanItems                  85_cli.ps1
  gui_select_all / gui_click / gui_confirm   review window      80_gui.ps1
  applies                 the filter in Invoke-PlPlan         50_changes.ps1 (Test-PlItemApplicable)
  bulk_ok                 Test-PlItemBulkSelectable           50_changes.ps1
  select_journal          Select-PlJournalRecords             85_cli.ps1
  resolve_specs           Resolve-PlInventoryActionSpec       85_cli.ps1
  find_capability         Find-PlCapability / ConvertTo-PlCapabilityState   30_providers.ps1
  profiles_src            Test-PlProfileData / Resolve-PlProfileChecks       (tools/profiles_src.py)

Invariants:
  C1  every given parameter is either used by the chosen mode or reported as ignored, never both
  C2  the chosen mode's own selector was given and no higher-precedence mode's selector was
  C3  usage error exactly when two change sources are given, -SaveProfile has no -Check, or -Apply is given
      where no change is planned (but with -About, which ignores everything else)
  C4  -Apply, -Include, -Exclude and -RestorePoint are used only when a change is planned; -About uses no parameter but itself;
      -NoElevate and -Theme are used by the window and by no other mode
  C5  a change happens only with Windows, mode Change, no usage error, -Apply, no -WhatIf, elevation, a
      ticked item and confirmation; exit 3 exactly when -Apply runs unelevated; exit 2 exactly when an
      apply failed, did not take, skipped items or could not journal; every error goes through the
      command-line error path (exit 1, no raw exception)
  C7  usage error also when a parameter that says what to do, or which file to read, is named with no value
  C6  switch:$false, $false, $null, '', @() and @('') count as not given; any other value (even 'False') is given
  S1  plan ticking: an item that cannot be applied is never ticked or applied; a Blocked item is applied
      only after an explicit override; '*' and Select all tick exactly the safe set; -Exclude wins; explicit
      includes of applicable items tick them; unmatched and refused selectors are reported exactly;
      selection is idempotent; the GUI and the command line agree
  J1  journal selection: no duplicates, 'last' is the newest batch, short or ambiguous prefixes (also a
      prefix that fits a batch and an entry of another batch) are refused, case does not matter
  V1  inventory specs: exact key first (keys may contain '='), the action may be left out only when the
      key has one action, case does not matter
  F1  features on demand: prefix match whatever version Windows reports, states map to Enabled/Disabled
  P1  fuzzed profiles: validator accepts exactly what an independent oracle accepts; resolution is
      (tagged + listed) - excluded, unique, in catalog order, with every listed mode kept
"""
import itertools
import json
import pathlib
import random
import re
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import profiles_src  # noqa: E402


class Problems:
    def __init__(self):
        self.items = []

    def add(self, cls, msg):
        self.items.append((cls, msg))

    def classes(self):
        return sorted({c for c, _ in self.items})


class SelError(Exception):
    pass


# =================================================================================== PowerShell semantics
class Switch:
    def __init__(self, present):
        self.present = present


def ps_str(v):
    """[string]$v"""
    if v is None:
        return ''
    if isinstance(v, bool):
        return 'True' if v else 'False'
    if isinstance(v, list):
        return ' '.join(ps_str(x) for x in v)
    return str(v)


def ps_truthy(v):
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v != ''
    if isinstance(v, list):
        return False if not v else (ps_truthy(v[0]) if len(v) == 1 else True)
    return bool(v)


def ps_ne_false(v):
    """$v -ne $false: the right side converts to the left side's type; on an array it filters."""
    def one(x):
        if x is None:
            return True
        if isinstance(x, bool):
            return x is not False
        if isinstance(x, str):
            return x.lower() != 'false'
        return True
    if isinstance(v, list):
        return [x for x in v if one(x)]
    return one(v)


# ======================================================================================== run mode ports
ALL = ['NoGui', 'OutputPath', 'ListChecks', 'Format', 'SkipInventory', 'NoElevate', 'Snapshot', 'CompareTo', 'Profile', 'Check', 'Mode',
       'Toggle', 'ToggleOff', 'InventoryAction', 'Restore', 'Replay', 'Batch', 'JournalPath', 'AllowUntrusted', 'Include', 'Exclude', 'Apply',
       'RestorePoint', 'ListProfiles', 'ListToggles', 'ListInventory', 'Journal', 'ExportJournal', 'SaveProfile', 'ProfileName', 'ProfileDescription', 'About', 'Theme',
       'ReportFormat', 'ReportSection']
SELECTORS = ['About', 'ListChecks', 'ListProfiles', 'ListToggles', 'Snapshot', 'CompareTo', 'Journal', 'ExportJournal', 'SaveProfile', 'ListInventory',
             'Profile', 'Check', 'Toggle', 'ToggleOff', 'InventoryAction', 'Restore', 'Replay', 'NoGui']
MODIFIERS = [p for p in ALL if p not in SELECTORS]
PRECEDENCE = ['About', 'ListChecks', 'List', 'Snapshot', 'Journal', 'SaveProfile', 'Inventory', 'Change', 'Headless', 'Gui']
CHANGE_SOURCES = ('Profile', 'Toggle', 'ToggleOff', 'InventoryAction', 'Restore', 'Replay')


def given_fixed(bound):
    out = set()
    for k, v in bound.items():
        if isinstance(v, Switch):
            v = v.present
        if v is None:
            continue
        if isinstance(v, bool):
            on = v
        elif isinstance(v, list):
            on = any(ps_str(x) != '' for x in v)
        else:
            on = ps_str(v) != ''
        if on:
            out.add(k)
    return out


def given_legacy(bound):
    out = set()
    for k, v in bound.items():
        if isinstance(v, Switch):
            v = v.present
        if (v is not None and ps_str(v) != '' and ps_truthy(ps_ne_false(v))
                and not (isinstance(v, list) and len([x for x in v if ps_str(x) != '']) == 0)):
            out.add(k)
    return out


def run_mode(given):
    err = ''
    sources = [s for s in CHANGE_SOURCES if s in given]
    if 'Check' in given and 'NoGui' not in given and 'SaveProfile' not in given:
        sources.append('Check')
    if 'About' in given:
        mode, uses = 'About', ['About']
    elif 'ListChecks' in given:
        mode, uses = 'ListChecks', ['ListChecks', 'Format', 'OutputPath']
    elif 'ListProfiles' in given or 'ListToggles' in given:
        mode, uses = 'List', ['ListProfiles', 'ListToggles']
    elif 'Snapshot' in given or 'CompareTo' in given:
        mode, uses = 'Snapshot', ['Snapshot', 'CompareTo'] + (['OutputPath'] if 'CompareTo' in given else [])
    elif 'Journal' in given or 'ExportJournal' in given:
        mode, uses = 'Journal', ['Journal', 'ExportJournal', 'JournalPath', 'Batch']
    elif 'SaveProfile' in given:
        mode, uses = 'SaveProfile', ['SaveProfile', 'Check', 'Mode', 'ProfileName', 'ProfileDescription']
        if 'Check' not in given:
            err = 'needs -Check'
    elif 'ListInventory' in given:
        mode, uses = 'Inventory', ['ListInventory', 'OutputPath']
    elif sources:
        mode = 'Change'
        uses = list(sources) + ['Include', 'Exclude', 'Apply', 'RestorePoint', 'OutputPath']
        if 'Check' in sources:
            uses.append('Mode')
        if 'Restore' in given or 'Replay' in given:
            uses += ['Batch', 'JournalPath', 'AllowUntrusted']
        if len(sources) > 1:
            err = 'one change at a time'
    elif 'NoGui' in given:
        mode, uses = 'Headless', ['NoGui', 'OutputPath', 'SkipInventory', 'Check', 'ReportFormat', 'ReportSection']
    else:
        mode, uses = 'Gui', ['NoElevate', 'Theme']
    if 'Apply' in given and mode not in ('Change', 'About'):
        err = err or 'nothing to apply'
    ignored = [a for a in ALL if a in given and a not in uses]
    return mode, ignored, err, uses


# A script whose variable is empty must not get another action than the line says (1.35.0, R-519).
NEEDS_VALUE = ('Profile', 'Check', 'Toggle', 'ToggleOff', 'InventoryAction', 'Batch', 'JournalPath', 'Snapshot', 'CompareTo', 'ExportJournal', 'SaveProfile')


def without_value(bound):
    """The parameters of NEEDS_VALUE that were named with nothing but blanks and commas."""
    out = []
    for k in NEEDS_VALUE:
        if k in bound:
            v = bound[k] if isinstance(bound[k], list) else [bound[k]]
            if not any(part.strip() for x in v for part in ps_str(x).split(',')):
                out.append(k)
    return out


# The parameters that select each mode; those of Change depend on what else is given (check_run_mode).
MODE_SELECTOR = {'About': {'About'}, 'ListChecks': {'ListChecks'}, 'List': {'ListProfiles', 'ListToggles'}, 'Snapshot': {'Snapshot', 'CompareTo'},
                 'Journal': {'Journal', 'ExportJournal'}, 'SaveProfile': {'SaveProfile'}, 'Inventory': {'ListInventory'},
                 'Change': set(), 'Headless': {'NoGui'}, 'Gui': set()}


class Tag:
    """The parameters of one case as text, made only when a problem is written: most of the millions have none."""

    def __init__(self, given):
        self.given = given

    def __str__(self):
        return ','.join(sorted(self.given))

    def __add__(self, more):
        return str(self) + more


def check_run_mode(P, port, given):
    mode, ignored, err, uses = port(given)
    used = given.intersection(uses)
    left = set(ignored)
    tag = Tag(given)
    if not used.isdisjoint(left) or used | left != given:
        P.add('C1', tag + ': given parameters not partitioned into used and ignored')
    srcs = [s for s in CHANGE_SOURCES if s in given]
    if 'Check' in given and 'NoGui' not in given and 'SaveProfile' not in given:
        srcs.append('Check')
    if mode not in MODE_SELECTOR:
        P.add('C2', tag + ': unknown mode ' + str(mode))
        return mode, err
    if mode != 'Gui' and not (srcs if mode == 'Change' else MODE_SELECTOR[mode] & given):
        P.add('C2', '%s: mode %s chosen without its selector' % (tag, mode))
    for higher in PRECEDENCE:
        if higher == mode:
            break
        if srcs if higher == 'Change' else not given.isdisjoint(MODE_SELECTOR[higher]):
            P.add('C2', '%s: mode %s chosen although %s outranks it' % (tag, mode, higher))
    want_err = (mode == 'Change' and len(srcs) > 1) or (mode == 'SaveProfile' and 'Check' not in given) or \
        ('Apply' in given and mode in ('ListChecks', 'List', 'Snapshot', 'Journal', 'SaveProfile', 'Inventory', 'Headless', 'Gui'))
    if bool(err) != want_err:
        P.add('C3', '%s: error %r, expected %s' % (tag, err, want_err))
    if mode != 'Change':
        for p in ('Apply', 'Include', 'Exclude', 'RestorePoint'):
            if p in used:
                P.add('C4', '%s: -%s used by %s' % (tag, p, mode))
    # -About only reads: whatever else is given is reported as ignored, never acted on.
    if mode == 'About' and used != {'About'}:
        P.add('C4', '%s: -About uses %s' % (tag, ', '.join(sorted(used - {'About'}))))
    # What belongs to the window: used there, and reported as ignored by every mode without a window.
    for p in ('NoElevate', 'Theme'):
        if p in given and (p in used) != (mode == 'Gui'):
            P.add('C4', '%s: -%s %s by %s' % (tag, p, 'used' if p in used else 'ignored', mode))
    return mode, err


def check_given(P, port):
    cases = [({'Apply': Switch(False)}, set()), ({'Apply': Switch(True)}, {'Apply'}), ({'Apply': False}, set()), ({'Apply': True}, {'Apply'}),
             ({'Profile': ''}, set()), ({'Profile': None}, set()), ({'Check': []}, set()), ({'Check': ['']}, set()), ({'Check': ['', None]}, set()),
             ({'Check': ['', 'X']}, {'Check'}), ({'Mode': 'Off'}, {'Mode'}), ({'Profile': 'False'}, {'Profile'}), ({'OutputPath': 'false'}, {'OutputPath'}),
             ({'ProfileName': 'FALSE'}, {'ProfileName'}), ({'Check': ['False']}, {'Check'}), ({'Include': ['', 'false']}, {'Include'}),
             ({'Batch': '0'}, {'Batch'}), ({'Profile': ' '}, {'Profile'})]
    for bound, want in cases:
        got = port(bound)
        if got != want:
            P.add('C6', '%r -> %s, want %s' % ({k: (v.present if isinstance(v, Switch) else v) for k, v in bound.items()}, sorted(got), sorted(want)))


def check_without_value(P, port):
    cases = [({'Profile': ''}, ['Profile']), ({'Profile': None}, ['Profile']), ({'Profile': 'x'}, []), ({'Check': []}, ['Check']), ({'Check': ['']}, ['Check']),
             ({'Check': [',']}, ['Check']), ({'Check': [' , ', '']}, ['Check']), ({'Check': ['', 'A']}, []), ({'Check': [',A']}, []), ({'Batch': ['']}, ['Batch']),
             ({'JournalPath': ''}, ['JournalPath']), ({'JournalPath': ' '}, ['JournalPath']), ({'OutputPath': ''}, []), ({'Include': ['']}, []), ({'Exclude': []}, []),
             ({'ProfileName': ''}, []), ({'Toggle': '', 'Restore': Switch(True)}, ['Toggle']), ({'Restore': Switch(False)}, []), ({}, [])]
    for bound, want in cases:
        if port(bound) != want:
            P.add('C7', '%r -> %s, want %s' % (sorted(bound), port(bound), want))


# ======================================================================== main dispatch (90_main.ps1)
# Modes that read nothing from Windows and so run on any operating system.
ANY_OS = ('About', 'ListChecks', 'List')
ENV_KEYS = ['windows', 'throws', 'bad_check_id', 'apply', 'whatif', 'admin', 'confirmed', 'failed', 'journal_failed', 'skipped']


def main_fixed(mode, err, env):
    """(changed, exit_code, how): how is 'cli-error' for errors reported by Write-PlCliError."""
    if err:
        return False, 1, 'cli-error'
    if mode in ('About', 'ListChecks', 'List'):
        return (False, 1, 'cli-error') if env['throws'] else (False, 0, mode)
    if not env['windows']:
        return False, 1, 'cli-error'
    if mode == 'Gui':
        return False, 0, mode
    if env['throws']:
        return False, 1, 'cli-error'
    if mode != 'Change':
        if mode == 'Headless' and env['bad_check_id']:
            return False, 1, 'cli-error'
        return False, 0, mode
    if not env['apply']:
        return False, 0, 'preview'
    if env['whatif']:
        return False, 0, 'whatif'
    if not env['admin']:
        return False, 3, 'cli-error'
    if env['ticked'] == 0:
        return False, 0, 'nothing-to-apply'
    if not env['confirmed']:
        return False, 0, 'declined'
    bad = env['failed'] or env['journal_failed'] or env['skipped']
    return True, (2 if bad else 0), 'applied'


def main_legacy(mode, err, env):
    if err:
        return False, 1, 'cli-error'
    if mode in ('About', 'ListChecks', 'List'):
        return (False, 1, 'raw-exception') if env['throws'] else (False, 0, mode)
    if not env['windows']:
        return False, 1, 'cli-error'
    if mode == 'Snapshot':
        return (False, 1, 'raw-exception') if env['throws'] else (False, 0, mode)
    if mode == 'Gui':
        return False, 0, mode
    if env['throws']:
        return False, 1, 'cli-error'
    if mode != 'Change':
        if mode == 'Headless' and env['bad_check_id']:
            return False, 1, 'cli-error'
        return False, 0, mode
    if env['ticked'] == 0:
        return False, 0, 'nothing-to-apply'
    if not env['apply']:
        return False, 0, 'preview'
    if env['whatif']:
        return False, 0, 'whatif'
    if not env['admin']:
        return False, 3, 'cli-error'
    if not env['confirmed']:
        return False, 0, 'declined'
    return True, (2 if env['failed'] else 0), 'applied'


def check_main(P, port):
    n = 0
    for mode in PRECEDENCE:
        for err in ('', 'x'):
            for bits in itertools.product([False, True], repeat=len(ENV_KEYS)):
                env = dict(zip(ENV_KEYS, bits))
                for ticked in (0, 2):
                    env['ticked'] = ticked
                    changed, code, how = port(mode, err, env)
                    n += 1
                    live = mode == 'Change' and not err and env['windows'] and not env['throws']
                    want_changed = live and env['apply'] and not env['whatif'] and env['admin'] and ticked > 0 and env['confirmed']
                    want3 = live and env['apply'] and not env['whatif'] and not env['admin']
                    want2 = want_changed and (env['failed'] or env['journal_failed'] or env['skipped'])
                    can_throw = mode != 'Gui'
                    want1 = bool(err) or (not env['windows'] and mode not in ANY_OS) or \
                        (env['throws'] and can_throw and (env['windows'] or mode in ANY_OS)) or \
                        (mode == 'Headless' and env['windows'] and not env['throws'] and env['bad_check_id'] and not err)
                    want = 1 if want1 else (3 if want3 else (2 if want2 else 0))
                    tag = 'mode=%s err=%r %s' % (mode, err, ','.join(k for k in ENV_KEYS if env[k]) + ' ticked=%d' % ticked)
                    if changed != want_changed:
                        P.add('C5', tag + ': changed=%s' % changed)
                    if code != want:
                        P.add('C5', tag + ': exit %d, want %d' % (code, want))
                    if code == 1 and how != 'cli-error':
                        P.add('C5', tag + ': error not reported through the command-line error path (%s)' % how)
    return n


# ================================================================================ plan ticking ports
SAFETY_PREFIXES = ('Blocked', 'Journal integrity', 'OVERRIDE', 'LOCKOUT RISK', 'LOWERS PROTECTION, not selected', 'ALREADY CONFIGURED', 'Current state unreadable')
GUI_SELECT_ALL_LEGACY = ('Blocked', 'Journal integrity', 'LOCKOUT RISK', 'LOWERS PROTECTION', 'ALREADY CONFIGURED', 'Current state unreadable')


def note_starts(note, prefixes):
    return any(note.lower().startswith(p.lower()) for p in prefixes)


def is_blocked(it):
    return bool(it.get('Blocked')) or note_starts(it['Note'], ('Blocked', 'Journal integrity'))


def applies_fixed(it):
    return bool(it.get('CanApply', True)) and (not is_blocked(it) or bool(it.get('Override')))


def applies_legacy(it):
    return True


def bulk_ok_fixed(it):
    return bool(it.get('CanApply', True)) and not is_blocked(it) and not note_starts(it['Note'], SAFETY_PREFIXES)


RLO = chr(0x202E)


def find_by_key(rows, text):
    """Find-PlByKey: the rows with that key, or the rows whose key is shown that way; nothing when the text
    could mean two different keys. The lists of hidden characters are read from the source by text_harness."""
    text = ps_str(text)
    exact = [r for r in rows if r['Key'].lower() == text.lower()]
    if not text or '<u+' not in text.lower():
        return exact
    import text_harness
    shown = [r for r in rows if r['Key'].lower() != text.lower() and text_harness.visible(r['Key']).lower() == text.lower()]
    if not shown:
        return exact
    if exact or len({r['Key'].upper() for r in shown}) != 1:
        return []
    return shown


def select_items_fixed(items, include, exclude, applies=applies_fixed, bulk_ok=bulk_ok_fixed):
    """Select-PlPlanItems: -Exclude * first, then -Include *, then named includes, then named excludes."""
    unmatched, refused = [], []
    inc = [x for x in (include or []) if ps_str(x) != '']
    exc = [x for x in (exclude or []) if ps_str(x) != '']
    if '*' in exc:
        for it in items:
            it['Include'] = False
    if '*' in inc:
        for it in items:
            if bulk_ok(it):
                it['Include'] = True
    for lst, value in ((inc, True), (exc, False)):
        for sel in lst:
            if sel == '*':
                continue
            named = [it for it in items if sel.lower() == it['CheckId'].lower()] + find_by_key(items, sel)
            if not named:
                unmatched.append(sel)
                continue
            for it in named:
                if value and not applies(it):
                    if sel not in refused:
                        refused.append(sel)
                    continue
                it['Include'] = value
    return unmatched, refused


def select_items_legacy(items, include, exclude):
    unmatched = []
    for lst, value in ((include, True), (exclude, False)):
        for sel in [s for s in (lst or []) if ps_str(s) != '']:
            hit = False
            for it in items:
                if sel != '*' and sel.lower() != it['CheckId'].lower() and sel.lower() != it['Key'].lower():
                    continue
                hit = True
                if value and it['Note'].lower().startswith('blocked'):
                    continue
                it['Include'] = value
            if not hit:
                unmatched.append(sel)
    return unmatched, None


def gui_select_all_fixed(items):
    for it in items:
        if bulk_ok_fixed(it):
            it['Include'] = True


def gui_select_all_legacy(items):
    for it in items:
        if not note_starts(it['Note'], GUI_SELECT_ALL_LEGACY):
            it['Include'] = True


def gui_click_fixed(it, checked):
    """Review grid click: rows that fail Test-PlItemApplicable stay unticked (their checkbox is disabled)."""
    if applies_fixed(it):
        it['Include'] = checked


def gui_click_legacy(it, checked):
    it['Include'] = checked


def gui_confirm_fixed(items, answer_yes):
    """Review window Apply: the untrusted prompt covers every ticked untrusted or Blocked item."""
    chosen = [i for i in items if i['Include']]
    flagged = [i for i in chosen if not i.get('Trusted', True) or is_blocked(i)]
    return not (flagged and not answer_yes)


def gui_confirm_legacy(items, answer_yes):
    chosen = [i for i in items if i['Include']]
    flagged = [i for i in chosen if not i.get('Trusted', True) or i['Note'].startswith('OVERRIDE:')]
    if flagged and not answer_yes:
        return False
    return True


def make_items(rnd):
    """Plan items shaped like New-PlPlan, New-PlActionPlan and New-PlPlanFromJournal build them."""
    kinds = [
        # note, include, CanApply, Blocked, Override, Trusted
        ('', True, True, False, False, True),
        ('Turns on X.', True, True, False, False, True),
        ('ALREADY CONFIGURED, not selected: set by policy. Tick it to apply anyway.', False, True, False, False, True),
        ('LOCKOUT RISK, not selected: remote access.', False, True, False, False, True),
        ('LOWERS PROTECTION, not selected: weaker. Tick it to apply anyway.', False, True, False, False, True),
        ('LOWERS PROTECTION: AV-RTP passes now and would not afterwards.', True, True, False, False, True),
        ('Current state unreadable: access denied', False, True, False, False, True),
        ('Already in the requested state', False, True, False, False, True),
        ('Blocked: Registry value is not a Palisade-managed setting', False, True, True, False, True),
        ('Journal integrity check failed at or before this line', False, True, True, False, False),
        ('OVERRIDE: Blocked: Registry value is not a Palisade-managed setting. Note.', False, True, True, True, True),
        ('OVERRIDE: Journal integrity check failed at or before this line. Note.', False, True, True, True, False),
        ('Value was redacted in the journal', False, False, False, False, True),
        ('Palisade cannot create or delete a Service', False, False, False, False, True),
        ('Original change is not reversible', False, False, False, False, True),
        ("The recorded state is 'not set', which Palisade cannot write back for a MpPref setting; use Default or set it manually", False, False, False, False, True),
        ('App packages cannot be reinstalled by Palisade (reinstall from the Microsoft Store)', False, False, False, False, True),
        ('Original change failed; nothing to restore', False, False, False, False, True),
        ('Already in this state', False, False, False, False, True),
        ('Blocked: Registry value is not a Palisade-managed setting. Value was redacted in the journal', False, False, True, False, True),
    ]
    items = []
    for i, (note, inc, can, blk, ovr, tr) in enumerate(kinds):
        items.append({'CheckId': 'CHK-%d' % (i % 6), 'Key': 'Registry|K|%d' % i, 'Note': note, 'Include': inc, 'CanApply': can,
                      'Blocked': blk, 'Override': ovr, 'Trusted': tr})
    rnd.shuffle(items)
    return items


def check_selection(P, select, select_all, click, confirm, applies, legacy_shape=False):
    rnd = random.Random(11)
    base = make_items(rnd)
    vocab = ['*', 'chk-0', 'CHK-1', 'CHK-5', 'registry|k|7', 'Registry|K|11', 'registry|k|9', 'CHK-9', '', None]
    n = 0
    for inc in itertools.chain.from_iterable(itertools.combinations(vocab, r) for r in range(0, 3)):
        for exc in itertools.chain.from_iterable(itertools.combinations(vocab, r) for r in range(0, 3)):
            items = [dict(x) for x in base]
            before = {x['Key']: x['Include'] for x in items}
            unmatched, refused = select(items, list(inc), list(exc))
            n += 1
            tag = 'inc=%s exc=%s' % (inc, exc)
            for it in items:
                named = lambda lst: [s for s in lst if s and s != '*' and s.lower() in (it['CheckId'].lower(), it['Key'].lower())]
                explicit = named(inc)
                if it['Include'] and not applies_fixed(it):
                    P.add('S1', '%s: %r ticked although it cannot be applied' % (tag, it['Note'][:40]))
                if named(exc) and it['Include']:
                    P.add('S1', '%s: an item named in -Exclude is still ticked' % tag)
                if '*' in inc and not explicit and not before[it['Key']] and it['Include'] and not bulk_ok_fixed(it):
                    P.add('S1', "%s: '*' ticked %r" % (tag, it['Note'][:40]))
                if explicit and not named(exc) and applies_fixed(it) and not it['Include']:
                    P.add('S1', '%s: explicit include of an applicable item did not tick it' % tag)
                if '*' in exc:
                    # Select none first: only -Include * (the bulk set) and named includes can tick afterwards
                    want = bool((('*' in inc and bulk_ok_fixed(it)) or (explicit and applies_fixed(it))) and not named(exc))
                    if it['Include'] != want:
                        P.add('S1', '%s: after -Exclude * the row %r is %s, want %s' % (tag, it['Note'][:40], it['Include'], want))
                elif not explicit and not named(exc) and '*' not in inc and it['Include'] != before[it['Key']]:
                    P.add('S1', '%s: a row no selector names changed' % tag)
            for s in [x for x in list(inc) + list(exc) if x]:
                hit = s == '*' or any(s.lower() in (it['CheckId'].lower(), it['Key'].lower()) for it in base)
                if hit == (s in unmatched):
                    P.add('S1', '%s: unmatched report wrong for %r' % (tag, s))
            if refused is not None:
                want_ref = [s for s in inc if s and s != '*' and any(s.lower() in (it['CheckId'].lower(), it['Key'].lower()) and not applies_fixed(it) for it in base)]
                if sorted(set(want_ref)) != sorted(set(refused)):
                    P.add('S1', '%s: refused %s, want %s' % (tag, refused, want_ref))
            again = [dict(x) for x in items]
            select(again, list(inc), list(exc))
            if [x['Include'] for x in again] != [x['Include'] for x in items]:
                P.add('S1', tag + ': selection is not idempotent')
    # GUI Select all = command line '*'
    a = [dict(x) for x in base]
    select_all(a)
    b = [dict(x) for x in base]
    select(b, ['*'], [])
    if [x['Include'] for x in a] != [x['Include'] for x in b]:
        P.add('S1', "Select all and '*' tick different items")
    for it in a:
        if it['Include'] and not bulk_ok_fixed(it) and not dict((x['Key'], x['Include']) for x in base)[it['Key']]:
            P.add('S1', 'Select all ticked %r' % it['Note'][:40])
    # GUI end to end: any clicks, any prompt answer; nothing that cannot be applied gets applied
    mrnd = random.Random(5)
    masks = [0, (1 << len(base)) - 1] + [mrnd.getrandbits(len(base)) for _ in range(3000)]
    for mask in masks:
        for yes in (False, True):
            items = [dict(x) for x in base]
            for i, it in enumerate(items):
                click(it, bool(mask >> i & 1))
            for it in items:
                if it['Include'] and not applies_fixed(it):
                    P.add('S1', 'GUI shows %r ticked, which cannot be applied' % it['Note'][:40])
            if not confirm(items, yes):
                continue
            n += 1
            for it in items:
                if it['Include'] and it.get('CanApply', True) and not applies(it):
                    P.add('S1', 'GUI: %r was ticked and confirmed but would not be applied' % it['Note'][:40])
                if it['Include'] and applies(it):
                    if not it.get('CanApply', True):
                        P.add('S1', 'GUI applied %r, which cannot be applied' % it['Note'][:40])
                    if is_blocked(it) and not it.get('Override'):
                        P.add('S1', 'GUI applied Blocked %r without an override (Allow entries that fail...)' % it['Note'][:40])
                    if (is_blocked(it) or not it.get('Trusted', True)) and not yes:
                        P.add('S1', 'GUI applied %r without the untrusted prompt' % it['Note'][:40])
    # the apply layer on its own (Invoke-PlPlan): whatever a caller ticks, only applicable items run
    for it in make_items(random.Random(3)):
        for ovr in (False, True):
            for inc in (False, True):
                x = dict(it, Override=ovr, Include=inc)
                want = bool(x['CanApply']) and (not is_blocked(x) or ovr)
                if bool(applies(x)) != want:
                    P.add('S1', 'apply filter: %r Override=%s -> %s, want %s' % (x['Note'][:40], ovr, applies(x), want))
                n += 1
    return n


# ============================================================================== journal selection ports
class Rec:
    def __init__(self, eid, batch, t):
        self.id, self.batch, self.time = eid, batch, t


def batches_newest_first(records):
    groups = {}
    for r in records:
        groups.setdefault(r.batch.lower(), []).append(r)
    return sorted(groups.values(), key=lambda g: g[0].time, reverse=True)


def select_journal(records, batch, legacy=False):
    sel = [x.strip() for b in (batch or []) if ps_str(b) != '' for x in ps_str(b).split(',') if x.strip()]
    if not sel:
        sel = ['last']
    picked, have = [], set()
    for s in sel:
        if s.lower() == 'all':
            found = list(records)
        elif s.lower() == 'last':
            bs = batches_newest_first(records)
            if not bs:
                raise SelError('empty')
            found = bs[0]
        else:
            if len(s) < 8:
                raise SelError('short')
            bm = sorted({r.batch for r in records if r.batch.lower().startswith(s.lower())})
            em = [r for r in records if r.id.lower().startswith(s.lower())]
            if legacy:
                if len(bm) > 1 or len(em) > 1:
                    raise SelError('ambiguous')
            elif len(bm) + len(em) > 1:
                raise SelError('ambiguous')
            if len(bm) == 1:
                found = [r for r in records if r.batch.lower() == bm[0].lower()]
            elif len(em) == 1:
                found = em
            else:
                raise SelError('none')
        for r in found:
            if r.id.lower() in have:
                continue
            have.add(r.id.lower())
            picked.append(r)
    return picked


def check_select_journal(P, port):
    rnd = random.Random(7)
    hexd = '0123456789abcdef'
    n = 0
    for trial in range(500):
        nb = rnd.randint(0, 4)
        records = []
        for b in range(nb):
            bid = ''.join(rnd.choice(hexd) for _ in range(8)) + '-b%d' % b
            t = '2026-%02d-%02dT00:00:00.0000000Z' % (rnd.randint(1, 12), rnd.randint(1, 28))
            for e in range(rnd.randint(1, 3)):
                records.append(Rec(''.join(rnd.choice(hexd) for _ in range(8)) + '-e%d%d' % (b, e), bid, t))
        if nb >= 2 and rnd.random() < 0.3:
            # an entry of one batch whose id starts like another batch's id
            other = [r for r in records if r.batch != records[0].batch]
            if other:
                records.append(Rec(other[0].batch[:8] + '-collide', records[0].batch, records[0].time))
        cands = ['last', 'all', 'LAST', 'All', '', None, 'abc', 'zzzzzzzz']
        cands += [r.batch[:8] for r in records[:2]] + [r.batch.upper() for r in records[:1]] + [r.id[:10] for r in records[:2]]
        for k in range(4):
            sel = [rnd.choice(cands) for _ in range(rnd.randint(0, 3))]
            if rnd.random() < 0.2 and len(sel) > 1:
                sel = [','.join(ps_str(x) for x in sel if x)]
            n += 1
            flat = [x.strip() for b in sel if b for x in ps_str(b).split(',') if x.strip()] or ['last']
            try:
                out = port(records, sel)
            except SelError as e:
                if str(e) == 'empty' and records:
                    P.add('J1', 'empty error with records present')
                if str(e) == 'short' and not any(len(x) < 8 and x.lower() not in ('all', 'last') for x in flat):
                    P.add('J1', 'short error without a short selector: %s' % sel)
                continue
            ids = [r.id.lower() for r in out]
            if len(ids) != len(set(ids)):
                P.add('J1', 'duplicates for %s' % sel)
            want = set()
            for s in flat:
                if s.lower() == 'all':
                    want |= {r.id.lower() for r in records}
                elif s.lower() == 'last':
                    newest = max((r.time for r in records), default=None)
                    want |= {r.id.lower() for r in records if r.time == newest and r.batch.lower() == max(
                        (x for x in records if x.time == newest), key=lambda x: 0).batch.lower()} if records else set()
                elif len(s) < 8:
                    P.add('J1', 'short selector %r accepted' % s)
                else:
                    bm = {r.batch.lower() for r in records if r.batch.lower().startswith(s.lower())}
                    em = {r.id.lower() for r in records if r.id.lower().startswith(s.lower())}
                    if len(bm) + len(em) == 0:
                        P.add('J1', 'selector %r fits nothing but was accepted' % s)
                    want |= {r.id.lower() for r in records if r.batch.lower() in bm} | em
            if 'last' not in [x.lower() for x in flat] and set(ids) != want:
                P.add('J1', 'selection for %s is not what was asked for' % sel)
            for s in flat:
                if s.lower() in ('all', 'last') or len(s) < 8:
                    continue
                kinds = {('b', r.batch.lower()) for r in records if r.batch.lower().startswith(s.lower())}
                kinds |= {('e', r.id.lower()) for r in records if r.id.lower().startswith(s.lower())}
                if len(kinds) > 1:
                    P.add('J1', '%r fits %d batches and entries but was accepted' % (s, len(kinds)))
            if flat == ['last'] and records:
                newest = max(r.time for r in records)
                if any(r.time != newest for r in out):
                    P.add('J1', "'last' returned an older batch")
    return n


# ============================================================================= inventory spec ports
def split_specs(specs, rows):
    """powershell.exe -File passes a list as one text; it is split where the next key begins (1.35.0, R-525)."""
    out = []
    for s in [s for s in specs if s]:
        parts = [p for p in re.split(r',\s*(?=[A-Za-z]+\|)', s) if p]
        out += parts if len(parts) > 1 and not find_by_key(rows, s) else [s]
    return out


def resolve_specs(specs, rows, legacy=False, find=str.rfind, split=split_specs):
    acts = []
    for spec in [s for s in specs if s] if legacy else split(specs, rows):
        key, label = spec, ''
        lookup = (lambda t: [r for r in rows if r['Key'].lower() == t.lower()]) if legacy else (lambda t: find_by_key(rows, t))
        if legacy or not lookup(spec):
            eq = find(spec, '=')
            if eq > 0:
                key, label = spec[:eq], spec[eq + 1:]
        m = lookup(key)
        if not m:
            raise SelError('no key')
        if label:
            m = [r for r in m if r['Action'].lower() == label.lower()]
        labels = sorted({r['Action'] for r in m})
        if not m:
            raise SelError('no action')
        if len(labels) > 1:
            raise SelError('several')
        acts.append(m[0])
    return acts


def HIDDEN_KEY_ROWS(run):
    """A value named with a right-to-left override, and a pair that is shown alike: one holds the character,
    the other the nine letters."""
    return [{'Key': run + '|E' + RLO + 'F', 'Action': 'Remove value'}, {'Key': run + '|G' + RLO + 'H', 'Action': 'Remove value'},
            {'Key': run + '|G<U+202E>H', 'Action': 'Remove value'}]


def HIDDEN_KEY_CASES(run):
    return [(run + '|E<U+202E>F', 'ok'), (run + '|E<U+202E>F=Remove value', 'ok'), ((run + '|E<U+202E>F').lower(), 'ok'), (run + '|E' + RLO + 'F', 'ok'),
            (run + '|G<U+202E>H', 'no key'), (run + '|G<U+202E>H=Remove value', 'no key'), (run + '|G' + RLO + 'H', 'ok'), (run + '|E<U+202D>F', 'no key')]


def check_specs(P, port):
    run = 'Registry|HKCU\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN'
    rows = [{'Key': 'Service|FOOSVC', 'Action': 'Stop and disable service'}, {'Key': 'Service|FOOSVC', 'Action': 'Set service to Manual'},
            {'Key': 'Task|\\X\\T', 'Action': 'Disable task'}, {'Key': run + '|A=B', 'Action': 'Remove value'},
            {'Key': run + '|C=', 'Action': 'Remove value'}, {'Key': run + '|=D', 'Action': 'Remove value'},
            {'Key': run + '|P,Q', 'Action': 'Remove value'}, {'Key': run + '|P,Service|X', 'Action': 'Remove value'}] + HIDDEN_KEY_ROWS(run)
    # One text with several specs: every one of them, in order.
    many = ['Task|\\X\\T=Disable task,Service|FOOSVC=Set service to Manual', 'task|\\x\\t, ' + run + '|P,Q=Remove value', run + '|A=B,' + run + '|C=,' + run + '|=D']
    for text, want in zip(many, ([2, 1], [2, 6], [3, 4, 5])):
        try:
            got = [rows.index(a) for a in port([text], rows)]
        except SelError as e:
            got = str(e)
        if got != want:
            P.add('V1', '%r: got %s, want %s' % (text, got, want))
    cases = HIDDEN_KEY_CASES(run) + [('Service|FOOSVC=Stop and disable service', 'ok'), ('service|foosvc=set SERVICE to manual', 'ok'), ('Service|FOOSVC', 'several'),
             ('Task|\\X\\T', 'ok'), ('task|\\x\\t=Disable task', 'ok'), ('Service|NOPE', 'no key'), ('Service|FOOSVC=Restart', 'no action'),
             (run + '|A=B', 'ok'), (run + '|A=B=Remove value', 'ok'), (run.lower() + '|a=b', 'ok'), (run + '|C=', 'ok'), (run + '|C==Remove value', 'ok'),
             (run + '|=D', 'ok'), (run + '|=D=remove VALUE', 'ok'), (run + '|A', 'no key'), (run + '|P,Q', 'ok'), (run + '|P,Q=Remove value', 'ok'),
             (run + '|P,Service|X', 'ok'), ('Task|\\X\\T,Service|NOPE', 'no key'), ('Task|\\X\\T=Disable task,Service|FOOSVC', 'several')]
    for spec, want in cases:
        try:
            port([spec], rows)
            got = 'ok'
        except SelError as e:
            got = str(e)
        if got != want:
            P.add('V1', '%r: got %s, want %s' % (spec, got, want))
    return len(cases)


# ========================================================================== features on demand ports
def capability_state(state):
    return 'Enabled' if state in ('Installed', 'InstallPending', 'PartiallyInstalled') else 'Disabled'


def find_capability(table, name):
    prefix = name.upper()
    for k in sorted(table):
        if k.startswith(prefix):
            return table[k]
    return None


def check_capabilities(P, find=find_capability, state_of=capability_state):
    states = ['NotPresent', 'UninstallPending', 'Staged', 'Removed', 'Installed', 'InstallPending', 'Superseded', 'PartiallyInstalled']
    n = 0
    for st in states:
        for ident in ('VBSCRIPT~~~~', 'VBScript~~~~0.0.1.0', 'VBSCRIPT~~~~10.0.26100.1'):
            table = {ident.upper(): {'Name': ident, 'State': st}, 'BROWSER.INTERNETEXPLORER~~~~0.0.11.0': {'Name': 'x', 'State': 'Installed'}}
            c = find(table, 'VBSCRIPT~~~~')
            n += 1
            if c is None or c['Name'] != ident:
                P.add('F1', 'prefix lookup missed %s' % ident)
            want = 'Enabled' if st in ('Installed', 'InstallPending', 'PartiallyInstalled') else 'Disabled'
            if state_of(st) != want:
                P.add('F1', 'state %s mapped to %s' % (st, state_of(st)))
    if find({'VBSCRIPTX': {'Name': 'VBScriptX', 'State': 'Installed'}}, 'VBSCRIPT~~~~') is not None:
        P.add('F1', 'a different capability matched the prefix')
    return n


# ================================================================================== journal tail
import re as _re
ZERO = '0' * 64
_TAILRE = _re.compile(r'^\{"hash":"([0-9a-f]{64})"')


def tail_reference(data):
    """What the tail must be: the hash of the last non-blank line, read the way Test-PlJournalText reads it."""
    text = data.decode('utf-8', 'replace')
    if text.startswith('\ufeff'):
        text = text[1:]
    last = None
    for line in text.split('\n'):
        if line.strip():
            last = line.strip()
    if last is None:
        return ZERO
    m = _TAILRE.match(last)
    return m.group(1) if m else None


def tail_port(data, window=8192, grow=4, untrimmed=False, one_window=False):
    """Port of Get-PlJournalTailFromStream (50_changes.ps1): backwards read with a growing window."""
    n = len(data)
    while True:
        start = max(0, n - window)
        text = data[start:].decode('utf-8', 'replace')
        if start == 0 and text.startswith('\ufeff'):
            text = text[1:]
        if not untrimmed:
            text = text.rstrip()
        nl = text.rfind('\n')
        if len(text) > 0 and (nl >= 0 or start == 0):
            last = text[nl + 1:].strip()
            m = _TAILRE.match(last)
            return m.group(1) if m else None
        if start == 0:
            return ZERO
        if one_window:
            return None
        window *= grow


def check_tail(P, port):
    rnd = random.Random(42)
    hexd = '0123456789abcdef'
    n = 0
    for trial in range(400):
        parts = []
        if rnd.random() < 0.1:
            parts.append('\ufeff')
        for _ in range(rnd.randint(0, 6)):
            kind = rnd.random()
            h = ''.join(rnd.choice(hexd) for _ in range(64))
            pad = 'x' * rnd.choice([0, 10, 3000, 9000, 40000])
            if kind < 0.75:
                line = '{"hash":"%s","prev":"%s","entry":{"t":"%s"}}' % (h, ZERO, pad)
            elif kind < 0.85:
                line = '  ' + '{"hash":"%s","prev":"%s","entry":{}}' % (h, ZERO)
            elif kind < 0.92:
                line = 'garbage ' + pad
            else:
                line = ' \t '
            parts.append(line + rnd.choice(['\n', '\r\n', '\n\n', '\n \n']))
        if rnd.random() < 0.2 and parts:
            parts[-1] = parts[-1].rstrip('\r\n')
        if rnd.random() < 0.1:
            parts.append(' ' * rnd.choice([1, 9000, 20000]) + '\n')
        data = ''.join(parts).encode('utf-8')
        n += 1
        want = tail_reference(data)
        got = port(data)
        if got != want:
            P.add('T1', 'tail of a %d-byte journal: got %s, want %s' % (len(data), got, want))
    return n


# ================================================================================== profile fuzzing
def oracle_errors(data, index):
    """Independent restatement of the palisade.profile/1 rules (not a copy of profiles_src.validate)."""
    if not isinstance(data, dict):
        return True
    if set(data) - {'format', 'name', 'description', 'caution', 'basedOn', 'checks', 'exclude'}:
        return True
    if data.get('format') != 'palisade.profile/1':
        return True
    nm = data.get('name')
    if not isinstance(nm, str) or not nm.strip() or len(nm) > 60:
        return True
    for f in ('description', 'caution'):
        v = data.get(f)
        if v is not None and (not isinstance(v, str) or len(v) > 600):
            return True
    if not data.get('description'):
        return True
    def as_list(v):
        return v if isinstance(v, list) else ([v] if v is not None else [])
    tags = as_list(data.get('basedOn'))
    if any(t not in ('Essential', 'Strict', 'Baseline') for t in tags):
        return True
    entries = as_list(data.get('checks'))
    seen = set()
    for e in entries:
        if isinstance(e, str):
            cid, mode = e, 'Recommended'
        elif isinstance(e, dict):
            if set(e) - {'id', 'mode'}:
                return True
            cid, mode = e.get('id'), (e['mode'] if e.get('mode') is not None else 'Recommended')
        else:
            return True
        if not isinstance(cid, str) or not cid:
            return True
        if not isinstance(mode, str) or mode not in ('Recommended', 'Default', 'Off'):
            return True
        c = index.get(cid.upper())
        if c is None or c['id'] in seen:
            return True
        seen.add(c['id'])
        if not profiles_src.changeable(c) or not profiles_src.supports(c, mode):
            return True
    xs = set()
    for x in as_list(data.get('exclude')):
        if not isinstance(x, str):
            return True
        c = index.get(x.upper())
        if c is None or c['id'] in xs or c['id'] in seen:
            return True
        xs.add(c['id'])
    return not tags and not entries


def fuzz_profiles(n_cases, ids, seed=1303):
    rnd = random.Random(seed)
    out = []
    for i in range(n_cases):
        d = {'format': 'palisade.profile/1', 'name': 'P%d' % i, 'description': 'Fuzzed profile %d.' % i}
        if rnd.random() < 0.7:
            d['basedOn'] = rnd.sample(['Essential', 'Strict', 'Baseline'], rnd.randint(0, 3))
        entries = []
        for _ in range(rnd.randint(0, 6)):
            cid = rnd.choice(ids)
            if rnd.random() < 0.1:
                cid = cid.lower()
            entries.append(cid if rnd.random() < 0.5 else {'id': cid, 'mode': rnd.choice(['Recommended', 'Default', 'Off'])})
        if entries:
            d['checks'] = entries
        if rnd.random() < 0.5:
            d['exclude'] = rnd.sample(ids, rnd.randint(0, 4))
        r = rnd.random()
        if r < 0.04:
            d['extra'] = 1
        elif r < 0.08:
            d['format'] = 'palisade.profile/2'
        elif r < 0.12:
            d['name'] = ''
        elif r < 0.16:
            d['basedOn'] = ['essential']
        elif r < 0.20:
            d.setdefault('checks', []).append('NOPE-%d' % i)
        elif r < 0.24:
            d.setdefault('checks', []).append({'id': rnd.choice(ids), 'mode': 'Sometimes'})
        elif r < 0.27:
            d['description'] = ''
        elif r < 0.29:
            d['basedOn'] = 'Strict'
        elif r < 0.31:
            d['checks'] = rnd.choice(ids)
        out.append(d)
    return out


def confused_profiles(catalog):
    """Hand-made type confusion: arrays where text is expected, nested arrays, numbers, booleans, objects."""
    good = [c['id'] for c in catalog['checks'] if profiles_src.changeable(c) and all(profiles_src.supports(c, m) for m in ('Recommended', 'Default'))]
    a, b = good[0], good[1]
    ok = {'format': 'palisade.profile/1', 'name': 'T', 'description': 'Type confusion case.', 'basedOn': ['Essential']}
    out = []
    for field, values in [
            ('format', [['palisade.profile/1'], 1, None, True, 'Palisade.Profile/1']),
            ('name', [['T'], 5, None, ' ', 'x' * 60, 'x' * 61, True]),
            ('description', [['d'], 5, None, '', 'x' * 600, 'x' * 601]),
            ('caution', [5, ['c'], 'x' * 601, '', None]),
            ('basedOn', [[['Essential']], 5, True, {'a': 1}, 'Strict', [], ['Strict', 'Strict'], ['Essential', None]]),
            ('checks', [[[a]], {'id': a}, [5], [None], [{'id': a, 'mode': ['Default']}], [{'id': a, 'mode': 1}], [{'id': 5}],
                        [{'mode': 'Default'}], [{'id': a, 'extra': 1}], [{'id': a, 'mode': None}], [a, a.lower()], a, [''],
                        [{'id': a, 'mode': 'default'}], [[a, b]]]),
            ('exclude', [[5], [[a]], a, [a, a], [None], {'id': a}, []])]:
        for v in values:
            d = dict(ok)
            if v is None:
                d.pop(field, None)
            else:
                d[field] = v
            out.append(d)
    out.append({'format': 'palisade.profile/1', 'name': 'T', 'description': 'Nothing.'})
    out.append({'format': 'palisade.profile/1', 'name': 'T', 'description': 'Empty lists.', 'basedOn': [], 'checks': []})
    out.append({'format': 'palisade.profile/1', 'name': 'T', 'description': 'Both.', 'checks': [a], 'exclude': [a]})
    out.append({'format': 'palisade.profile/1', 'Name': 'T', 'description': 'Case of a field name.', 'basedOn': ['Strict']})
    out.append(['not', 'an', 'object'])
    out.append('text')
    return out


def check_profiles(P, catalog, cases, validate=None, resolve=None):
    validate = validate or profiles_src.validate
    resolve = resolve or profiles_src.resolve
    index = {c['id'].upper(): c for c in catalog['checks']}
    ids = [c['id'] for c in catalog['checks']]
    accepted = 0

    def as_list(v):
        return v if isinstance(v, list) else ([v] if v is not None else [])
    for d in cases:
        got = bool(validate(d, index))
        want = oracle_errors(d, index)
        if got != want:
            P.add('P1', 'validator=%s oracle=%s for %s' % (got, want, json.dumps(d)[:160]))
            continue
        if got:
            continue
        accepted += 1
        res = resolve(d, catalog, index)
        rids = [x[0] for x in res]
        if len(rids) != len(set(rids)):
            P.add('P1', 'duplicate ids in resolution')
        if rids != [x for x in ids if x in set(rids)]:
            P.add('P1', 'resolution not in catalog order')
        excl = {index[x.upper()]['id'] for x in as_list(d.get('exclude'))}
        modes = dict(res)
        for e in as_list(d.get('checks')):
            cid = index[(e if isinstance(e, str) else e['id']).upper()]['id']
            want_mode = 'Recommended' if isinstance(e, str) else (e.get('mode') or 'Recommended')
            if modes.get(cid) != want_mode:
                P.add('P1', '%s resolved as %s, listed as %s' % (cid, modes.get(cid), want_mode))
        tags = as_list(d.get('basedOn'))
        tagged = {c['id'] for c in catalog['checks'] if any(t in c.get('profiles', []) for t in tags)}
        listed = {index[(e if isinstance(e, str) else e['id']).upper()]['id'] for e in as_list(d.get('checks'))}
        if set(rids) != (tagged | listed) - excl:
            P.add('P1', 'resolution is not (tagged + listed) - excluded')
    return accepted


# ==================================================================================== suites and runs
PARTS = ('run', 'given', 'main', 'tick', 'journal', 'specs', 'caps', 'profiles', 'tail')


def suite(P, port, catalog, profile_cases, full=True, parts=PARTS, first=False):
    """Runs the parts over a set of ports. first: for a mutant, whose first problem says that it is caught; the
    millions of parameter sets after it would say the same again."""
    stats = {}
    if 'run' in parts:
        combos, modes = 0, {}
        for mask in range(1 << len(SELECTORS)):
            if first and P.items:
                break
            base = {SELECTORS[i] for i in range(len(SELECTORS)) if mask >> i & 1}
            for extra in ([None] + MODIFIERS) if full else [None, 'Apply', 'Include', 'Mode', 'Batch', 'OutputPath', 'Theme']:
                given = set(base)
                if extra:
                    given.add(extra)
                mode, _ = check_run_mode(P, port['run_mode'], given)
                modes[mode] = modes.get(mode, 0) + 1
                combos += 1
        stats['combos'], stats['modes'] = combos, modes
    if 'given' in parts:
        check_given(P, port['given'])
        check_without_value(P, port['no_value'])
    if 'main' in parts:
        stats['main'] = check_main(P, port['main'])
    if 'tick' in parts:
        stats['tick'] = check_selection(P, port['select'], port['select_all'], port['click'], port['confirm'], port['applies'])
    if 'journal' in parts:
        stats['journal'] = check_select_journal(P, port['journal'])
    if 'specs' in parts:
        stats['specs'] = check_specs(P, port['specs'])
    if 'caps' in parts:
        stats['caps'] = check_capabilities(P, port['find_cap'], port['cap_state'])
    if 'profiles' in parts:
        stats['profiles'] = check_profiles(P, catalog, profile_cases, port.get('validate'), port.get('resolve'))
    if 'tail' in parts:
        stats['tail'] = check_tail(P, port['tail'])
    return stats


FIXED = {'run_mode': run_mode, 'given': given_fixed, 'no_value': without_value, 'main': main_fixed, 'select': select_items_fixed, 'select_all': gui_select_all_fixed,
         'click': gui_click_fixed, 'confirm': gui_confirm_fixed, 'applies': applies_fixed, 'journal': select_journal, 'specs': resolve_specs,
         'find_cap': find_capability, 'cap_state': capability_state, 'tail': tail_port}
LEGACY = dict(FIXED, given=given_legacy, main=main_legacy, select=select_items_legacy, select_all=gui_select_all_legacy, click=gui_click_legacy,
              confirm=gui_confirm_legacy, applies=applies_legacy, journal=lambda r, b: select_journal(r, b, legacy=True),
              specs=lambda s, r: resolve_specs(s, r, legacy=True))
PART_OF = {'tail': 'tail', 'run_mode': 'run', 'given': 'given', 'no_value': 'given', 'main': 'main', 'select': 'tick', 'select_all': 'tick', 'click': 'tick', 'confirm': 'tick', 'applies': 'tick', 'journal': 'journal', 'specs': 'specs', 'find_cap': 'caps', 'cap_state': 'caps', 'validate': 'profiles', 'resolve': 'profiles'}
# 1.3.0 bugs and the invariant class each must trip in the legacy run
LEGACY_EXPECT = {'C5': 'R-36 unelevated -Apply exit 0, R-40 raw exceptions, journal failure exit 0', 'C6': "R-35 'False' values dropped",
                 'S1': 'R-37/R-38/R-39 un-appliable and blocked items ticked or applied', 'J1': 'R-41 batch/entry prefix collision',
                 'V1': "R-34 key with '='"}


def mutants():
    """One seeded defect each in the fixed ports; every one must be reported by some invariant."""
    def rm_swap(given):  # Journal outranks Snapshot
        if ('Journal' in given or 'ExportJournal' in given) and ('Snapshot' in given or 'CompareTo' in given) and 'ListChecks' not in given \
                and 'ListProfiles' not in given and 'ListToggles' not in given and 'About' not in given:
            return 'Journal', [a for a in ALL if a in given and a not in ('Journal', 'ExportJournal', 'JournalPath', 'Batch')], '', ['Journal', 'ExportJournal', 'JournalPath', 'Batch']
        return run_mode(given)

    def rm_apply_headless(given):
        m = run_mode(given)
        if m[0] == 'Headless':
            uses = m[3] + ['Apply']
            return m[0], [a for a in ALL if a in given and a not in uses], m[2], uses
        return m

    def rm_no_err(given):
        m = run_mode(given)
        return m[0], m[1], '', m[3]

    def rm_check_nogui(given):  # forgets that -Check with -NoGui is a headless scan
        g = set(given)
        if 'Check' in g and 'NoGui' in g and not (g & {'About', 'ListChecks', 'ListProfiles', 'ListToggles', 'Snapshot', 'CompareTo', 'Journal',
                                                       'ExportJournal', 'SaveProfile', 'ListInventory'}):
            g.discard('NoGui')
            m = run_mode(g)
            return m[0], m[1] + ['NoGui'], m[2], m[3]
        return run_mode(given)

    def rm_about_last(given):  # -About gives way to any other mode instead of outranking them all
        g = set(given)
        if 'About' in g and (g & set(SELECTORS)) != {'About'}:
            g.discard('About')
            m = run_mode(g)
            return m[0], m[1] + ['About'], m[2], m[3]
        return run_mode(given)

    def rm_about_uses(given):  # -About lets -OutputPath through as if it wrote a file
        m = run_mode(given)
        if m[0] == 'About':
            uses = m[3] + ['OutputPath']
            return m[0], [a for a in ALL if a in given and a not in uses], m[2], uses
        return m

    def rm_theme_dropped(given):  # the window does not take -Theme, so it is reported as ignored and never applied
        m = run_mode(given)
        if m[0] == 'Gui':
            uses = [u for u in m[3] if u != 'Theme']
            return m[0], [a for a in ALL if a in given and a not in uses], m[2], uses
        return m

    def rm_theme_headless(given):  # a scan without a window claims to use -Theme, so no warning says it did nothing
        m = run_mode(given)
        if m[0] == 'Headless':
            uses = m[3] + ['Theme']
            return m[0], [a for a in ALL if a in given and a not in uses], m[2], uses
        return m

    def main_about_windows_only(mode, err, env):  # -About refused off Windows, like a scan
        if mode == 'About' and not err and not env['windows']:
            return False, 1, 'cli-error'
        return main_fixed(mode, err, env)

    def given_bool_str(bound):
        return given_fixed({k: (False if v == 'False' else v) for k, v in bound.items()})

    def main_apply_before_admin(mode, err, env):
        r = main_fixed(mode, err, env)
        if r[1] == 3 and env['ticked'] == 0:
            return False, 0, 'nothing-to-apply'
        return r

    def main_ignore_skipped(mode, err, env):
        r = main_fixed(mode, err, env)
        if r[0] and not env['failed'] and not env['journal_failed']:
            return True, 0, 'applied'
        return r

    def sel_star_all(items, inc, exc):
        return select_items_fixed(items, inc, exc, bulk_ok=lambda it: applies_fixed(it))

    def sel_no_refuse(items, inc, exc):
        return select_items_fixed(items, inc, exc, applies=lambda it: not is_blocked(it) or it.get('Override'))

    def sel_exclude_first(items, inc, exc):
        u2, r2 = select_items_fixed(items, [], exc)
        u1, r1 = select_items_fixed(items, inc, [])
        return u1 + u2, r1

    def sel_exclude_all_last(items, inc, exc):
        un, rf = select_items_fixed(items, inc, [x for x in (exc or []) if x != '*'])
        if '*' in (exc or []):
            for it in items:
                it['Include'] = False
        return un, rf

    def sel_bulk_old_prefix(items, inc, exc):
        return select_items_fixed(items, inc, exc, bulk_ok=lambda it: bulk_ok_fixed(it) and not it['Note'].startswith('LOWERS PROTECTION'))

    def sel_case(items, inc, exc):
        un, rf = [], []
        for lst, value in ((inc, True), (exc, False)):
            for sel in [s for s in (lst or []) if ps_str(s) != '']:
                hit = False
                for it in items:
                    if sel != '*' and sel != it['CheckId'] and sel != it['Key']:
                        continue
                    hit = True
                    if value and (not applies_fixed(it) if sel != '*' else not bulk_ok_fixed(it)):
                        if sel != '*' and sel not in rf:
                            rf.append(sel)
                        continue
                    it['Include'] = value
                if not hit:
                    un.append(sel)
        return un, rf

    def confirm_no_override(items, yes):
        chosen = [i for i in items if i['Include']]
        flagged = [i for i in chosen if not i.get('Trusted', True)]
        return not (flagged and not yes)

    def j_short7(records, batch):
        try:
            return select_journal(records, batch)
        except SelError as e:
            if str(e) != 'short':
                raise
            return []

    def j_nodedupe(records, batch):
        out = select_journal(records, batch)
        return out + out[:1]

    def j_last_oldest(records, batch):
        flat = [x.strip() for b in (batch or []) if ps_str(b) != '' for x in ps_str(b).split(',') if x.strip()] or ['last']
        if flat == ['last'] and records:
            bs = batches_newest_first(records)
            return bs[-1]
        return select_journal(records, batch)

    def rm_apply_no_err(given):  # -NoGui -Apply scans, changes nothing and ends with 0 (1.34.0)
        m = run_mode(given)
        return m[0], m[1], ('' if m[2] == 'nothing to apply' else m[2]), m[3]

    def no_value_comma(bound):  # a lone comma counts as a value, and -Check , scans everything
        return [k for k in without_value(bound) if not (isinstance(bound[k], list) and any(',' in ps_str(x) for x in bound[k]))]

    def specs_no_split(specs, rows):
        return resolve_specs(specs, rows, split=lambda s, r: [x for x in s if x])

    def specs_split_always(specs, rows):  # a key with ",Kind|" in it is torn apart
        return resolve_specs(specs, rows, split=lambda s, r: [p for x in s for p in re.split(r',\s*(?=[A-Za-z]+\|)', x) if p])

    def specs_first_eq(specs, rows):
        return resolve_specs(specs, rows, find=str.find)

    def specs_no_several(specs, rows):
        try:
            return resolve_specs(specs, rows)
        except SelError as e:
            if str(e) == 'several':
                return [rows[0]]
            raise

    def cap_exact(table, name):
        return table.get(name.upper())

    def cap_staged(st):
        return 'Enabled' if st in ('Installed', 'InstallPending', 'PartiallyInstalled', 'Staged') else 'Disabled'

    def tail_fixed_window(data):
        return tail_port(data, one_window=True)

    def tail_untrimmed(data):
        return tail_port(data, untrimmed=True)

    def tail_no_single_line(data):
        r = tail_port(data)
        if b'\n' not in data.strip():
            return ZERO
        return r

    def val_no_extra(d, index):
        if isinstance(d, dict) and 'extra' in d:
            d = {k: v for k, v in d.items() if k != 'extra'}
        return profiles_src.validate(d, index)

    def res_no_exclude(d, catalog, index):
        d2 = dict(d)
        d2.pop('exclude', None)
        return profiles_src.resolve(d2, catalog, index)

    return {
        'run mode: Journal outranks Snapshot': dict(FIXED, run_mode=rm_swap),
        'run mode: -Apply used by -NoGui': dict(FIXED, run_mode=rm_apply_headless),
        'run mode: no usage errors': dict(FIXED, run_mode=rm_no_err),
        'run mode: -Apply with nothing to apply is no error': dict(FIXED, run_mode=rm_apply_no_err),
        'no value: a lone comma is a value': dict(FIXED, no_value=no_value_comma),
        'specs: a list in one text is not split': dict(FIXED, specs=specs_no_split),
        'specs: a key with a comma and a bar is split': dict(FIXED, specs=specs_split_always),
        'run mode: -Check -NoGui plans a change': dict(FIXED, run_mode=rm_check_nogui),
        'run mode: -About gives way to other modes': dict(FIXED, run_mode=rm_about_last),
        'run mode: -About uses -OutputPath': dict(FIXED, run_mode=rm_about_uses),
        'dispatch: -About refused off Windows': dict(FIXED, main=main_about_windows_only),
        'run mode: the window ignores -Theme': dict(FIXED, run_mode=rm_theme_dropped),
        'run mode: a headless scan uses -Theme': dict(FIXED, run_mode=rm_theme_headless),
        "given: 'False' dropped": dict(FIXED, given=given_bool_str),
        'dispatch: empty plan before elevation check': dict(FIXED, main=main_apply_before_admin),
        'dispatch: skipped items exit 0': dict(FIXED, main=main_ignore_skipped),
        "ticking: '*' ticks risky items": dict(FIXED, select=sel_star_all),
        'ticking: explicit include of un-appliable items': dict(FIXED, select=sel_no_refuse),
        'ticking: exclude applied before include': dict(FIXED, select=sel_exclude_first),
        'ticking: case-sensitive ids': dict(FIXED, select=sel_case),
        'ticking: -Exclude * applied last': dict(FIXED, select=sel_exclude_all_last),
        "ticking: own-journal restore rows left out of '*'": dict(FIXED, select=sel_bulk_old_prefix),
        'ticking: GUI prompt ignores Blocked': dict(FIXED, confirm=confirm_no_override),
        'ticking: GUI click ticks anything': dict(FIXED, click=gui_click_legacy),
        'ticking: apply filter off': dict(FIXED, applies=applies_legacy),
        'journal: short prefixes accepted': dict(FIXED, journal=j_short7),
        'journal: duplicates': dict(FIXED, journal=j_nodedupe),
        "journal: 'last' is the oldest": dict(FIXED, journal=j_last_oldest),
        "specs: split on the first '='": dict(FIXED, specs=specs_first_eq),
        'specs: several actions not refused': dict(FIXED, specs=specs_no_several),
        'capability: exact name match': dict(FIXED, find_cap=cap_exact),
        'capability: Staged counts as installed': dict(FIXED, cap_state=cap_staged),
        'profiles: unknown fields accepted': dict(FIXED, validate=val_no_extra),
        'profiles: exclude ignored': dict(FIXED, resolve=res_no_exclude),
        'journal tail: window never grows': dict(FIXED, tail=tail_fixed_window),
        'journal tail: trailing newline kept': dict(FIXED, tail=tail_untrimmed),
        'journal tail: one-line journal read as empty': dict(FIXED, tail=tail_no_single_line),
    }


SWITCH_PARAMS = {'About', 'NoGui', 'ListChecks', 'SkipInventory', 'NoElevate', 'Restore', 'Replay', 'AllowUntrusted', 'Apply', 'RestorePoint',
                 'ListProfiles', 'ListToggles', 'ListInventory', 'Journal'}
ARRAY_PARAMS = {'Check', 'InventoryAction', 'Batch', 'Include', 'Exclude', 'ReportFormat', 'ReportSection'}


def write_corpus(catalog, profile_cases):
    """Inputs and the fixed ports' answers, for tests/Cli.Tests.ps1 to replay against the real functions."""
    import hashlib
    rnd = random.Random(2026)
    c = {'format': 'palisade.clicorpus/1', 'note': 'Generated by tests/cli_harness.py --write-corpus; do not edit.'}
    pool = {'switch': [True, False], 'string': ['x', '', 'False', 'false', '0', ' ', 'C:\\out'],
            'array': [['a'], [''], ['', ''], ['False'], ['a', ''], [], [','], [' , '], ['a,b']]}
    runs, seen = [], set()
    singles = [[n] for n in ALL]
    for names in singles + [rnd.sample(ALL, rnd.randint(2, 7)) for _ in range(900)]:
        params = []
        for n in names:
            kind = 'switch' if n in SWITCH_PARAMS else ('array' if n in ARRAY_PARAMS else 'string')
            params.append({'name': n, 'kind': kind, 'value': rnd.choice(pool[kind]) if len(names) > 1 else pool[kind][0]})
        key = json.dumps(params, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        bound = {x['name']: (Switch(x['value']) if x['kind'] == 'switch' else x['value']) for x in params}
        mode, ignored, err, _ = run_mode(given_fixed(bound))
        if mode != 'About' and without_value(bound):
            err = 'no value'
        code = {'switch': 'w', 'string': 't', 'array': 'a'}
        runs.append([[[x['name'], code[x['kind']], x['value']] for x in params], mode, ','.join(ignored), bool(err)])
    c['runMode'] = runs

    base = make_items(random.Random(11))
    c['selectItems'] = base
    c['itemFlags'] = [{'index': i, 'override': o, 'blocked': is_blocked(dict(it, Override=o)), 'applicable': applies_fixed(dict(it, Override=o)),
                       'bulk': bulk_ok_fixed(dict(it, Override=o))} for i, it in enumerate(base) for o in (False, True)]
    vocab = ['*', 'chk-0', 'CHK-1', 'CHK-5', 'registry|k|7', 'Registry|K|11', 'registry|k|9', 'Registry|K|18', 'CHK-9', '']
    sels = []
    for _ in range(300):
        inc, exc = rnd.sample(vocab, rnd.randint(0, 3)), rnd.sample(vocab, rnd.randint(0, 2))
        items = [dict(x) for x in base]
        unmatched, refused = select_items_fixed(items, inc, exc)
        sels.append([inc, exc, ''.join('1' if x['Include'] else '0' for x in items), unmatched, refused])
    c['select'] = sels

    hexd = '0123456789abcdef'
    jcases = []
    for trial in range(150):
        records, nb = [], rnd.randint(0, 4)
        times = sorted(rnd.sample(range(1, 300), nb))
        for b in range(nb):
            bid = ''.join(rnd.choice(hexd) for _ in range(8)) + '-b%d' % b
            t = '2026-01-01T00:00:00.%07dZ' % times[b]
            for e in range(rnd.randint(1, 3)):
                records.append(Rec(''.join(rnd.choice(hexd) for _ in range(8)) + '-e%d%d' % (b, e), bid, t))
        if nb >= 2 and rnd.random() < 0.3:
            other = [r for r in records if r.batch != records[0].batch]
            records.append(Rec(other[0].batch[:8] + '-collide', records[0].batch, records[0].time))
        cands = ['last', 'all', 'LAST', '', 'abc', 'zzzzzzzz'] + [r.batch[:8] for r in records[:2]] + [r.batch.upper() for r in records[:1]] + [r.id[:10] for r in records[:2]]
        for k in range(2):
            sel = [rnd.choice(cands) for _ in range(rnd.randint(0, 3))]
            if rnd.random() < 0.2 and len(sel) > 1:
                sel = [','.join(x for x in sel if x)]
            try:
                want = {'ids': [r.id for r in select_journal(records, sel)]}
            except SelError as e:
                want = {'error': str(e)}
            jcases.append(dict(want, records=[[r.id, r.batch, r.time] for r in records], batch=sel))
    c['journal'] = jcases

    run = 'Registry|HKCU\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN'
    rows = [{'Key': 'Service|FOOSVC', 'Action': 'Stop and disable service'}, {'Key': 'Service|FOOSVC', 'Action': 'Set service to Manual'},
            {'Key': 'Task|\\X\\T', 'Action': 'Disable task'}, {'Key': run + '|A=B', 'Action': 'Remove value'},
            {'Key': run + '|C=', 'Action': 'Remove value'}, {'Key': run + '|=D', 'Action': 'Remove value'},
            {'Key': run + '|P,Q', 'Action': 'Remove value'}, {'Key': run + '|P,Service|X', 'Action': 'Remove value'}] + HIDDEN_KEY_ROWS(run)
    specs = []
    for spec in [x for x, _ in HIDDEN_KEY_CASES(run)] + ['Service|FOOSVC=Stop and disable service', 'service|foosvc=set SERVICE to manual', 'Service|FOOSVC', 'Task|\\X\\T',
                 'task|\\x\\t=Disable task', 'Service|NOPE', 'Service|FOOSVC=Restart', run + '|A=B', run + '|A=B=Remove value', run.lower() + '|a=b',
                 run + '|C=', run + '|C==Remove value', run + '|=D', run + '|=D=remove VALUE', run + '|A', run + '|P,Q', run + '|P,Service|X', 'Task|\\X\\T,Service|NOPE',
                 'Task|\\X\\T=Disable task,Service|FOOSVC=Set service to Manual', 'task|\\x\\t, ' + run + '|P,Q=Remove value', run + '|A=B,' + run + '|C=,' + run + '|=D']:
        try:
            specs.append({'spec': spec, 'index': ','.join(str(rows.index(a)) for a in resolve_specs([spec], rows))})
        except SelError as e:
            specs.append({'spec': spec, 'error': str(e)})
    c['specRows'], c['specs'] = rows, specs

    index = {x['id'].upper(): x for x in catalog['checks']}
    profs = []
    for d in profile_cases[:300]:
        errs = profiles_src.validate(d, index)
        entry = {'json': json.dumps(d), 'valid': not errs}
        if not errs:
            res = profiles_src.resolve(d, catalog, index)
            text = ','.join('%s:%s' % x for x in res)
            entry['count'] = len(res)
            entry['sha256'] = hashlib.sha256(text.encode('ascii')).hexdigest()
        profs.append(entry)
    c['profiles'] = profs
    out = ROOT / 'tests' / 'cli_corpus.json'
    out.write_bytes(json.dumps(c, separators=(',', ':')).encode('ascii'))
    print('cli corpus: %d run-mode cases, %d tick cases, %d item flags, %d journal cases, %d specs, %d profiles (%d valid) -> %s (%d bytes)' % (
        len(runs), len(sels), len(c['itemFlags']), len(jcases), len(specs), len(profs), sum(1 for x in profs if x['valid']), out.name, out.stat().st_size))


def main():
    t0 = time.time()
    catalog = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))
    ids = [c['id'] for c in catalog['checks']]
    cases = confused_profiles(catalog) + fuzz_profiles(20000, ids)
    quick = '--quick' in sys.argv
    if '--write-corpus' in sys.argv:
        write_corpus(catalog, cases)

    P = Problems()
    s = suite(P, FIXED, catalog, cases if not quick else cases[:3000], full=not quick)
    print('cli harness: %d parameter combinations (%s), %d dispatch states, %d tick selections and GUI runs, %d journal selections, '
          '%d inventory specs, %d capability states, %d fuzzed profiles (%d valid), %d journal tails' % (
              s['combos'], ', '.join('%s %d' % (k, s['modes'][k]) for k in PRECEDENCE if k in s['modes']), s['main'], s['tick'], s['journal'],
              s['specs'], s['caps'], len(cases) if not quick else 3000, s['profiles'], s['tail']))
    for cls, msg in P.items[:30]:
        print('PROBLEM %s %s' % (cls, msg))
    ok = not P.items

    L = Problems()
    # The two share the port of the run mode, which has just been over every parameter set.
    same = {'run'} if LEGACY['run_mode'] is FIXED['run_mode'] else set()
    suite(L, LEGACY, catalog, cases[:2000], full=False, parts=[p for p in PARTS if p not in same])
    got = set(L.classes())
    want = set(LEGACY_EXPECT)
    if got != want:
        ok = False
        print('LEGACY: 1.3.0 ports tripped %s, expected exactly %s' % (sorted(got), sorted(want)))
    else:
        print('legacy: the 1.3.0 ports fail in exactly the expected classes (%s): %s' % (', '.join(sorted(got)), sum(1 for _ in L.items)))

    killed, survivors = 0, []
    for name, port in mutants().items():
        M = Problems()
        touched = {PART_OF[k] for k in port if port[k] is not FIXED.get(k)}
        suite(M, port, catalog, cases[:1500], full=False, parts=touched, first=True)
        if M.items:
            killed += 1
        else:
            survivors.append(name)
    if survivors:
        ok = False
        for name in survivors:
            print('MUTANT SURVIVED: ' + name)
    print('mutants: %d of %d killed' % (killed, killed + len(survivors)))
    print('%d problem(s) in %.1fs' % (len(P.items) + len(survivors) + (0 if got == want else 1), time.time() - t0))
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
