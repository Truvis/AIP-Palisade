#!/usr/bin/env python3
"""
Item harness: the commands of a listed row (src/77_commands.ps1), the tables behind them, and the window slots
that show them.

A row of a list can be opened (double-click, Enter, right-click), and the Hardened box of a setting ticks one of
its commands for Review and apply. What a row offers comes from pure functions:
a row in, command objects out. This file is their line-by-line Python port. It builds the row of every catalog
check on a set of Windows variants in every state the combination harness can simulate (stock, hardened, Windows
default, switched off, the default value written out explicitly, half hardened, hardened but not running yet),
computes the commands, and holds them against a port of the planner (New-PlPlan) and against the rules below.

  J1  a command that writes a check is enabled exactly when its plan would hold at least one change, in each of
      the three modes, and "Switch this protection off" exists only for a check that has an off value
  J2  every row offers a way to change it: a check Palisade writes has both write commands (each enabled, or with
      a reason); a check it only reads has a route (a Windows page, the list of its items, or a sentence saying
      who changes it); an inventory item has an action, a check to go to, or a route
  J3  every command reads as a command: an imperative label in sentence case with no full stop, at most 48
      characters, ending in "..." exactly when a review follows; an explanation in full sentences; an icon that
      pslint has verified in both icon fonts; a known tier; enabled exactly when there is no reason
  J4  no row has more commands than the details window has slots, and no two commands of a row share a label
  J5  while a task runs, no command that needs a task is enabled, and every command that does not stays enabled
  J6  the explanation of a write to a single setting names the value it writes and where
  J7  a write is marked as not undoable exactly when the journal cannot undo it (an app package removed, a process
      ended, a WMI subscription or a file share removed), and then says how to get back what it removed
  J8  inventory: every action label in the collectors has a side-effect text, every kind of item a collector
      lists has a route, an enabling action is reviewed as lowering protection, and an action is offered as
      label + "..."
  J9  every route target, in the catalog and in the kind table, has exactly one of the forms Start-PlRoute opens,
      and every Settings page it names is on the documented list
  J10 the details window has the slots the code fills (PlItemSlots command slots, three facts)
  J11 a recorded change: Restore is refused exactly by the entry-only rules of New-PlPlanFromJournal, in its order
  J12 the switch of a setting (what ticking its Hardened box plans): it names one enabled command of the row that
      the journal can undo, in the direction of the flip (recommended when the row does not pass; the Windows
      default or off, whichever is the only one, when it does); a row that can be hardened in one step has a
      switch; and a flip ends in the other position: after the plan of that command the row passes when it did
      not, and no longer passes when it did. A switch without a command says why
  J13 "Show the flagged items" of a check fed by the inventory is enabled exactly when the last scan flagged items
      for it (status Fail or Warn), and says why when it is not

Each rule is run against a wrong variant of the port that must break it (W1..W8); a rule no variant can break is
not testing anything. --corpus writes tests/item_corpus.json: rows with the commands this port computes, which
tests/Items.Tests.ps1 replays against the real functions on Windows, text for text.

  python3 tests/item_harness.py            invariants and wrong variants
  python3 tests/item_harness.py --corpus   the same, and write the corpus
"""
import copy
import json
import pathlib
import re
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))
import combo_harness as ch  # noqa: E402
import pslint  # noqa: E402
import routes_src  # noqa: E402

CAT = ch.CAT
INDEX = {c['id'].upper(): c for c in CAT['checks']}
SRC = {p.name: p.read_text(encoding='ascii') for p in sorted((ROOT / 'src').glob('*.ps1'))}
CMD_SRC = SRC['77_commands.ps1']
GUI_SRC = SRC['80_gui.ps1']
problems = []


def problem(cls, msg):
    problems.append((cls, msg))


# ------------------------------------------------------------------ tables read from the PowerShell source
def ps_unquote(s):
    return s.replace("''", "'")


def ps_pairs(text):
    """Key = 'value' pairs of one PowerShell hashtable line."""
    return {k: ps_unquote(v) for k, v in re.findall(r"(\w+)\s*=\s*'((?:[^']|'')*)'", text)}


def ps_block(src, name):
    m = re.search(r'^\$script:' + name + r'\s*=\s*@\{\n(.*?)\n\}', src, re.M | re.S)
    if not m:
        sys.exit('item harness: $script:%s not found' % name)
    return m.group(1)


def ps_table_of_tables(src, name):
    out = {}
    for line in ps_block(src, name).split('\n'):
        m = re.match(r"\s*(\w+)\s*=\s*@\{(.*)\}\s*$", line)
        if m:
            out[m.group(1)] = ps_pairs(m.group(2))
    return out


def ps_table(src, name):
    out = {}
    for line in ps_block(src, name).split('\n'):
        m = re.match(r"\s*(?:'((?:[^']|'')*)'|(\w+))\s*=\s*'((?:[^']|'')*)'\s*$", line)
        if m:
            out[ps_unquote(m.group(1)) if m.group(1) is not None else m.group(2)] = ps_unquote(m.group(3))
    return out


BUSY_WHY = re.search(r"^\$script:PlBusyWhy = '([^']*)'", CMD_SRC, re.M).group(1)
TIER_NOTES = ps_table(CMD_SRC, 'PlTierNotes')
ONCE_NOTES = ps_table(CMD_SRC, 'PlOnceNotes')
ONCE_KINDS = re.findall(r"'(\w+)'", re.search(r"^\$script:PlOnceKinds = @\(([^)]*)\)", SRC['50_changes.ps1'], re.M).group(1))
WRITE_MODES = ps_table_of_tables(CMD_SRC, 'PlWriteModes')
KIND_ROUTES = ps_table_of_tables(CMD_SRC, 'PlKindRoutes')
ACTION_EFFECTS = ps_table(SRC['50_changes.ps1'], 'PlActionEffects')
ACTION_FALLBACK = re.search(r"function Get-PlActionEffects \{.*?\n    return '([^']*)'\n\}", SRC['50_changes.ps1'], re.S).group(1)
SLOTS = int(re.search(r'^\$script:PlItemSlots = (\d+)', GUI_SRC, re.M).group(1))
NOT_ADMIN = ' Palisade is not running as administrator, so the review is a preview only.'
TIERS = ('Journal', 'Once', 'Windows', 'Read', 'None')
NEEDS_TASK = ('Harden', 'Default', 'Off', 'Recheck', 'Action', 'Restore', 'Replay')
VERBS = ('Set', 'Switch', 'Check', 'Show', 'Open', 'Restore', 'Apply', 'Stop', 'Disable', 'Enable', 'Remove', 'Clear', 'Reset', 'End', 'Move')
for _k in ('Journal', 'Once', 'Windows'):
    if _k not in TIER_NOTES:
        sys.exit('item harness: PlTierNotes has no ' + _k)
if sorted(WRITE_MODES) != ['Def', 'Off', 'Rec']:
    sys.exit('item harness: PlWriteModes not read: %r' % sorted(WRITE_MODES))


# ------------------------------------------------------------------ port of src/77_commands.ps1
def sentence(text):
    t = (text or '').strip()
    if not t:
        return ''
    if t.endswith(('.', '!', '?')):
        return t
    return t + '.'


def limit_text(text, mx):
    if text is None or len(text) <= mx:
        return text
    return text[:mx] + ' ... [{:,} more characters]'.format(len(text) - mx)


def new_command(cid, label, explain, icon, tier, why='', arg=None):
    return {'Id': cid, 'Label': label, 'Explain': explain, 'Icon': icon, 'Tier': tier, 'Enabled': not why, 'Why': why, 'Arg': arg or {}}


# $script:PlAbsentRoutes: the route targets this PC does not have, each with why. Empty in the corpus, as on a PC
# that has them all; tests/Items.Tests.ps1 fills it for the cases of a missing console.
ABSENT_ROUTES = {}


def route_command(route, check_id='', status=''):
    label, target, text = route.get('l', ''), route.get('t', ''), route.get('x', '')
    if ABSENT_ROUTES.get(target):
        return new_command('Route', label, text + ' ' + TIER_NOTES['Windows'], 'E8E5', 'Windows', why=ABSENT_ROUTES[target], arg={'Target': target})
    if target == 'none':
        return new_command('None', label, text, 'E711', 'None', why=text)
    if target == 'tab:inventory':
        why = ''
        if status and status not in ('Fail', 'Warn'):
            why = NO_ITEMS.get(status, NO_ITEMS['Other'])
        return new_command('ShowItems', label, text + ' Changes nothing.', 'E8FD', 'Read', why=why, arg={'CheckId': check_id})
    return new_command('Route', label, text + ' ' + TIER_NOTES['Windows'], 'E8E5', 'Windows', arg={'Target': target})


def write_command(row, rows, mode, block='', is_admin=True):
    spec = WRITE_MODES[mode]
    flag = spec['Flag']
    todo = []
    unread = 0
    for t in rows:
        if str(t.get('Status', '')).casefold() == 'error':
            unread += 1
            continue
        v = t.get(flag, False)
        if v is None or bool(v):
            todo.append(t)
    why = block
    if not why and len(todo) == 0:
        if unread > 0:
            why = '{0} setting(s) of this check could not be read (see Detail). Use Check again first.'.format(unread)
        elif not bool(row.get(spec['Can'], False)):
            if mode == 'Def':
                why = 'Windows has no documented default for this setting, so there is nothing to go back to.'
            else:
                why = 'No such value is defined for this setting on this version of Windows.'
        elif mode == 'Rec' and row['Status'] != 'Pass':
            why = 'Every setting of this check already has the recommended value. The status comes from what is running right now (see Detail); a restart may be pending.'
        elif mode == 'Rec':
            why = 'Already at the recommended value.'
        elif mode == 'Def':
            why = 'Already at the Windows default.'
        else:
            why = 'Already switched off.'
    total = len(rows)
    if len(todo) == 1 and total == 1:
        one = todo[0]
        val = limit_text(str(one.get(spec['Value'], '') or ''), 160)
        if not val:
            val = spec['What']
        text = 'Writes {0} to {1}. Now: {2}.'.format(val, str(one.get('Location', '') or ''), limit_text(str(one.get('Current', '') or ''), 160))
    elif len(todo) > 0 and len(todo) == total:
        text = 'Writes {0} to all {1} settings of this check.'.format(spec['What'], total)
    elif len(todo) > 0:
        text = 'Writes {0} to {1} of the {2} settings of this check; the others already have it.'.format(spec['What'], len(todo), total)
    else:
        text = 'Writes {0} of this check.'.format(spec['What'])
    text += spec['Tail']
    tier = 'Journal'
    once_kind = ''
    for t in todo:
        if str(t.get('Kind', '')) in ONCE_KINDS:
            tier = 'Once'
            once_kind = str(t.get('Kind', ''))
    text += ' ' + TIER_NOTES[tier]
    if once_kind:
        text += ' ' + ONCE_NOTES[once_kind]
    if not is_admin:
        text += NOT_ADMIN
    return new_command(spec['Id'], spec['Label'], text, spec['Icon'], tier, why=why, arg={'CheckId': row['Id']})


def changeable(check):
    return check is not None and not routes_src.is_read_only(check)


SWITCH_TEXT = ps_table(CMD_SRC, 'PlSwitchText')
NO_ITEMS = ps_table(CMD_SRC, 'PlNoItemsWhy')


def switch_end(row, mode):
    """Port of Get-PlSwitchEnd: where the check ends if its Windows default (Def) or its off value (Off) is written."""
    flag = WRITE_MODES[mode]['Flag']
    after = 'OffStatus' if mode == 'Off' else 'DefStatus'
    writes = 0
    flips = unknown = False
    for t in (row.get('Targets') or []):
        if t is None or bool(t.get('Readonly', False)):
            continue
        v = t.get(flag, False)
        if v is None:
            unknown = True
            continue
        if not bool(v):
            continue
        writes += 1
        st = str(t.get(after, '') or '')
        if not st:
            unknown = True
        elif st != 'Pass':
            flips = True
    if flips:
        return 'Flips'
    if unknown:
        return 'Unknown'
    return 'Stays' if writes else 'None'


def row_switch(row, is_admin=True):
    """Port of Get-PlRowSwitch: what a tick in the Hardened box of a setting plans when Review and apply is clicked."""
    cmds = check_commands(row, is_admin, False, 'Checks')
    writes = [c for c in cmds if c['Id'] in ('Harden', 'Default', 'Off')]
    status = row['Status']
    out = {'Has': bool(writes), 'On': status == 'Pass', 'Can': False, 'Id': '', 'Tip': ''}
    if not writes:
        out['Tip'] = SWITCH_TEXT['ReadOnly']
        return out
    chk = INDEX.get(str(row.get('Id', '')).upper()) or {}
    if chk.get('info'):
        out.update(On=False, Tip=SWITCH_TEXT['Review'])
        return out
    if status not in ('Pass', 'Fail', 'Warn', 'Info'):
        out['Tip'] = writes[0]['Why'] or SWITCH_TEXT['Review']
        return out
    rows = [t for t in (row.get('Targets') or []) if t is not None]
    lead = ''
    if not out['On'] and rows and all(str(t.get('Status', '')) == 'Pass' for t in rows):
        out['On'] = True
        lead = SWITCH_TEXT['Pending'] + ' '
    if not is_admin:
        out['Tip'] = SWITCH_TEXT['NotAdmin']
        return out
    if not out['On']:
        h = next((c for c in writes if c['Id'] == 'Harden'), None)
        if h is None:
            out['Tip'] = SWITCH_TEXT['Review']
        elif not h['Enabled']:
            out['Tip'] = h['Why']
        else:
            out.update(Can=True, Id='Harden', Tip=SWITCH_TEXT['TickRec'] + ' ' + h['Explain'])
        return out
    ends = {'Default': switch_end(row, 'Def'), 'Off': switch_end(row, 'Off')}
    live = [c for c in writes if c['Id'] != 'Harden' and c['Enabled']]
    cands = [c for c in live if ends[c['Id']] == 'Flips']
    if len(cands) == 1 and cands[0]['Tier'] == 'Journal':
        out.update(Can=True, Id=cands[0]['Id'], Tip=lead + SWITCH_TEXT['Untick' + cands[0]['Id']] + ' ' + cands[0]['Explain'])
    elif len(cands) == 1:
        out['Tip'] = lead + SWITCH_TEXT['Once']
    elif len(cands) > 1:
        out['Tip'] = lead + SWITCH_TEXT['Two']
    elif any(ends[c['Id']] == 'Unknown' for c in live):
        out['Tip'] = lead + SWITCH_TEXT['Unknown']
    elif live:
        out['Tip'] = lead + SWITCH_TEXT['NoOff']
    elif not bool(row.get('CanDefault', False)) and not bool(row.get('CanOff', False)):
        out['Tip'] = lead + SWITCH_TEXT['NoDefault']
    else:
        out['Tip'] = lead + SWITCH_TEXT['AtDefault']
    return out


def check_commands(row, is_admin=True, busy=False, frm='Checks'):
    if row is None:
        return []
    out = []
    cid = row['Id']
    chk = INDEX.get(cid.upper())
    status = row['Status']
    if changeable(chk):
        rows = [t for t in (row.get('Targets') or []) if t is not None and not bool(t.get('Readonly', False))]
        block = ''
        if status == 'N/A':
            block = 'Does not apply to this PC: ' + sentence(row.get('Current', ''))
        elif len(rows) == 0 and status == 'Pass':
            # What the check switches off is not installed (applies.serviceAbsent = Pass).
            block = 'Nothing to change: ' + sentence(row.get('Current', ''))
        elif status == 'NeedsAdmin':
            block = 'Reading this setting needs administrator rights. Use Restart as administrator, then scan again.'
        elif len(rows) == 0:
            block = 'This check could not be read: ' + sentence(row.get('Current', '')) + ' Use Check again first.'
        elif busy:
            block = BUSY_WHY
        out.append(write_command(row, rows, 'Rec', block, is_admin))
        out.append(write_command(row, rows, 'Def', block, is_admin))
        if bool(row.get('CanOff', False)):
            out.append(write_command(row, rows, 'Off', block, is_admin))
    else:
        for r in ((chk or {}).get('routes') or []):
            out.append(route_command(r, cid, status))
        if not out:
            out.append(new_command('None', 'Not changed by Palisade', 'Palisade reads this check and does not write it.', 'E711', 'None', why='Palisade reads this check and does not write it.'))
    out.append(new_command('Recheck', 'Check again', 'Reads this check again without a full scan. Changes nothing.', 'E72C', 'Read', why=BUSY_WHY if busy else '', arg={'CheckId': cid}))
    if frm != 'Checks':
        out.append(new_command('ShowCheck', 'Show in Security settings', 'Selects this check on the Security settings tab, next to the value of each of its settings. Changes nothing.', 'E8FD', 'Read', arg={'CheckId': cid}))
    return out


def action_effects(label):
    return ACTION_EFFECTS.get(label) or ACTION_FALLBACK


def inv_commands(item, is_admin=True, busy=False):
    if item is None:
        return []
    out = []
    busy_why = BUSY_WHY if busy else ''
    for a in (item.get('Actions') or []):
        if a is None:
            continue
        label = str(a.get('Label', '') or '')
        text = action_effects(label)
        note = str(a.get('Note', '') or '')
        if note:
            text += ' ' + sentence(note)
        # What the journal cannot undo is known by the kind of the target (Test-PlReversible, $script:PlOnceKinds).
        tk = str((a.get('Target') or {}).get('kind', ''))
        tier = 'Once' if tk in ONCE_KINDS else 'Journal'
        text += ' ' + TIER_NOTES[tier]
        if tier == 'Once':
            text += ' ' + ONCE_NOTES[tk]
        if not is_admin:
            text += NOT_ADMIN
        icon = 'E8AB' if label.casefold().startswith('enable') else 'E72E'
        out.append(new_command('Action', label + '...', text, icon, tier, why=busy_why, arg={'Action': a}))
    ids = []
    for src in (str(item.get('Related', '') or ''), str(item.get('FindingText', '') or '')):
        for c in src.split(','):
            cid = c.strip()
            if cid and cid not in ids and cid.upper() in INDEX:
                ids.append(cid)
    for cid in ids[:2]:
        out.append(new_command('ShowCheck', 'Show check ' + cid, 'Selects {0} on the Security settings tab; its own window has the commands for that check. Changes nothing.'.format(cid), 'E8FD', 'Read', arg={'CheckId': cid}))
    path = str(item.get('Path', '') or '')
    if path and '\\' in path:
        out.append(new_command('OpenLoc', 'Open file location', 'Opens the folder of this file in File Explorer. Changes nothing.', 'E838', 'Read'))
    route = KIND_ROUTES.get(str(item.get('Kind', '')))
    if route is not None:
        out.append(route_command(route))
    if not out:
        out.append(new_command('None', 'Not changed by Palisade', 'Palisade lists this item and has no action for it.', 'E711', 'None', why='Palisade lists this item and has no action for it.'))
    return out


def entry_commands(row, is_admin=True, busy=False):
    if row is None:
        return []
    out = []
    rec = row.get('Record') or {}
    e = rec.get('Entry') or {}
    tail = ' ' + TIER_NOTES['Journal']
    if not bool(row.get('Trusted', True)):
        tail += ' This entry fails the integrity check: it starts unticked in the review and needs the option that allows such entries.'
    if not is_admin:
        tail += NOT_ADMIN
    why = ''
    if not bool(e.get('reversible', True)):
        why = 'This change cannot be undone from the journal (a removed app, for example, has to be reinstalled).'
    elif str(e.get('result', '') or '') == 'Failed' and not bool(e.get('changed', False)):
        why = 'The original change failed, so there is nothing to restore.'
    elif str((e.get('before') or {}).get('Data', '') or '') == '<redacted>':
        why = 'The value was hidden in the journal because its name looked like a secret, so it cannot be written back.'
    elif busy:
        why = BUSY_WHY
    before = limit_text(str(row.get('Before', '') or ''), 160)
    after = limit_text(str(row.get('After', '') or ''), 160)
    loc = str(row.get('Location', '') or '')
    # Only a change that hardened protected against something (-in compares without regard to case).
    undo = 'Whatever the change protected against applies again.'
    if str(e.get('action', '') or '').casefold() in ('default', 'off', 'restore', 'replay'):
        undo = 'That undoes the change.'
    out.append(new_command('Restore', 'Restore the value from before this change...', 'Writes back {0} to {1}. {2}'.format(before, loc, undo) + tail, 'E7A7', 'Journal', why=why, arg={'Records': [rec]}))
    why2 = ''
    if str((e.get('after') or {}).get('Data', '') or '') == '<redacted>':
        why2 = 'The value was hidden in the journal because its name looked like a secret, so it cannot be written again.'
    elif busy:
        why2 = BUSY_WHY
    out.append(new_command('Replay', 'Apply this change again...', 'Writes {0} to {1} again, with the side effects the change had.'.format(after, loc) + tail, 'E7A6', 'Journal', why=why2, arg={'Records': [rec]}))
    cid = str(row.get('CheckId', '') or '')
    if cid and cid.upper() in INDEX:
        out.append(new_command('ShowCheck', 'Show check ' + cid, 'Selects {0} on the Security settings tab with its value as of the last scan. Changes nothing.'.format(cid), 'E8FD', 'Read', arg={'CheckId': cid}))
    return out


def batch_commands(row, is_admin=True, busy=False):
    if row is None:
        return []
    out = []
    recs = [r for r in (row.get('Records') or []) if r is not None]
    why = ''
    if len(recs) == 0:
        why = 'This batch holds no changes.'
    elif busy:
        why = BUSY_WHY
    tail = ' ' + TIER_NOTES['Journal']
    if not is_admin:
        tail += NOT_ADMIN
    out.append(new_command('Restore', 'Restore everything this batch changed...', 'Plans the value from before each of the {0} change(s) of this batch; the review lists them and you choose.'.format(len(recs)) + tail, 'E7A7', 'Journal', why=why, arg={'Records': recs}))
    out.append(new_command('Replay', 'Apply this batch again...', 'Plans the recorded value of each of the {0} change(s) of this batch again; the review lists them and you choose.'.format(len(recs)) + tail, 'E7A6', 'Journal', why=why, arg={'Records': recs}))
    out.append(new_command('Report', 'Open the change report', 'Opens the HTML report of this batch, with the value before and after each change. Changes nothing.', 'E9F9', 'Read', why='This batch holds no changes.' if len(recs) == 0 else ''))
    return out


def drift_commands(row):
    if row is None:
        return []
    cid = str(row.get('CheckId', '') or '')
    if cid and cid.upper() in INDEX:
        return [new_command('ShowCheck', 'Show check ' + cid, 'Selects {0} on the Security settings tab; its own window has the commands that write this setting. Changes nothing.'.format(cid), 'E8FD', 'Read', arg={'CheckId': cid})]
    text = 'No check of Palisade writes this setting. Change it where it lives; the Setting column says where.'
    return [new_command('None', 'Not changed by Palisade', text, 'E711', 'None', why=text)]


def row_commands(kind, row, is_admin=True, busy=False, frm='Checks'):
    if kind == 'Check':
        return check_commands(row, is_admin, busy, frm)
    if kind == 'Inventory':
        return inv_commands(row, is_admin, busy)
    if kind == 'Entry':
        return entry_commands(row, is_admin, busy)
    if kind == 'Batch':
        return batch_commands(row, is_admin, busy)
    if kind == 'Drift':
        return drift_commands(row)
    return []


# ------------------------------------------------------------------ port of Invoke-PlCheck (the row) and New-PlPlan
RANK = {'Fail': 1, 'Error': 2, 'Warn': 3, 'NeedsAdmin': 4, 'Info': 5, 'Pass': 6, 'N/A': 7}


def resolve_type(t, before, desired):
    """Resolve-PlDesiredType."""
    if (before is not None and desired is not None and t['kind'] == 'Registry' and bool(ch.f(before, 'Exists', False))
            and bool(ch.f(desired, 'Exists', False)) and before.get('Type') == 'ExpandString' and desired.get('Type') == 'String'):
        return {'Exists': True, 'Type': 'ExpandString', 'Data': desired['Data']}
    return desired


def expected_state(t, before, desired):
    """Get-PlExpectedState: what a setting is expected to read back as once a wanted state has been written."""
    if desired is None:
        return before
    if t['kind'] != 'Service':
        return desired
    if before is None or not bool(ch.f(before, 'Exists', False)):
        return before
    return {'Exists': True, 'Start': ch.ps_str(ch.f(desired, 'Start')) or ch.ps_str(ch.f(before, 'Start')),
            'Status': ch.ps_str(ch.f(desired, 'Status')) or ch.ps_str(ch.f(before, 'Status'))}


def show(state):
    """A stand-in for Format-PlState: the commands only quote the text."""
    if state is None:
        return ''
    return json.dumps(state, sort_keys=True, separators=(',', ':'))


def judged_targets(check, states):
    """Get-PlCheckTargets with the states: a policy value that decides instead of a local one (field local) is a
    target only while it is set."""
    return [(t, s) for t, s in zip(ch.check_targets(check), states) if not (t.get('local') and not bool(ch.f(s, 'Exists', False)))]


def judge(t, state, os, check, states):
    """Test-PlTargetPass with Get-PlPolicyOver: a policy that is set and right makes the local value pass."""
    if t.get('policy'):
        for p, s in judged_targets(check, states):
            if p.get('local') and (p['path'], p['name']) == (t['policy']['path'], t['policy']['name']) and ch.target_pass(p, s, os, ch.FNS) == 'Pass':
                return 'Pass'
    return ch.target_pass(t, state, os, ch.FNS)


def build_row(check, os, states, is_admin=True, runtime='Pass'):
    res = {'Id': check['id'], 'Status': 'Error', 'Current': '', 'CanHarden': False, 'CanDefault': False, 'CanOff': False,
           'DefaultState': 'Unknown', 'Targets': []}
    unset = False
    if not ch.applies(check, os):
        res.update(Status='N/A', Current='Requires another Windows version or edition')
        return res
    if check.get('admin') and not is_admin:
        res.update(Status='NeedsAdmin', Current='Run Palisade elevated to evaluate this check')
        return res
    if check.get('eval'):
        res.update(Status='Fail', Current='what the evaluator found')
    else:
        targets = ch.check_targets(check)
        if not targets:
            res.update(Status='N/A', Current='No applicable targets on this system')
            return res
        worst = 'Pass'
        changed = unknown = False
        unset = True
        rows = []
        for t, state in judged_targets(check, states):
            row = {'Key': ch.label(t), 'Kind': t['kind'], 'Location': ch.label(t), 'Current': show(state), 'Recommended': '', 'Default': '',
                   'Off': '', 'Status': 'Error', 'DefaultState': 'Unknown', 'Readonly': bool(t.get('readonly', False)),
                   'ToRec': False, 'ToDef': False, 'ToOff': False, 'DefStatus': '', 'OffStatus': ''}
            rec = ch.desired_state(t, 'Recommended', os)
            if rec is not None:
                row['Recommended'] = show(rec)
            dfl = ch.desired_state(t, 'Default', os)
            if dfl is not None:
                row['Default'] = show(dfl)
                if rec is not None:
                    res['CanDefault'] = True
            if rec is not None:
                res['CanHarden'] = True
            off = ch.desired_state(t, 'Off', os)
            if off is not None:
                res['CanOff'] = True
            row['Status'] = judge(t, state, os, check, states)
            if row['Status'] != 'Pass' and bool(ch.f(state, 'Exists', True)):
                unset = False
            row['ToRec'] = rec is not None and row['Status'] != 'Pass'
            if dfl is not None:
                typed = resolve_type(t, state, dfl)
                row['ToDef'] = not ch.state_equal(t, state, typed)
                row['DefStatus'] = ch.target_pass(t, expected_state(t, state, typed), os, ch.FNS)
            if off is not None:
                row['Off'] = show(off)
                typed = resolve_type(t, state, off)
                row['ToOff'] = not ch.state_equal(t, state, typed)
                row['OffStatus'] = ch.target_pass(t, expected_state(t, state, typed), os, ch.FNS)
            cur = ch.effective_value(t, state, os)
            dv = ch.default_effective(t, os)
            if dv is None or cur is None:
                row['DefaultState'] = 'Unknown'
            elif ch.value_equal(cur, dv):
                row['DefaultState'] = 'Default'
            else:
                row['DefaultState'] = 'Changed'
            changed = changed or row['DefaultState'] == 'Changed'
            unknown = unknown or row['DefaultState'] == 'Unknown'
            if RANK[row['Status']] < RANK[worst]:
                worst = row['Status']
            rows.append(row)
        res['Targets'] = rows
        res['Status'] = worst
        res['Current'] = rows[0]['Current'] if len(rows) == 1 else '%d of %d settings compliant' % (sum(1 for r in rows if r['Status'] == 'Pass'), len(rows))
        res['DefaultState'] = 'Changed' if changed else ('Unknown' if unknown else 'Default')
    if check.get('runtimeFn') and res['Status'] == 'Pass' and runtime != 'Pass':
        res['Status'] = runtime
    elif (check.get('runtimeFn') and check.get('runtimeDefault') and not check.get('eval') and unset
          and res['Status'] in ('Warn', 'Fail') and runtime == 'Pass'):
        # On by default without the values being set (Credential Guard from Windows 11 22H2): a pass.
        res.update(Status='Pass', Current='Not set, and running: on by default')
    if check.get('info') and res['Status'] in ('Pass', 'Fail'):
        res['Status'] = 'Info'
    return res


def not_installed(t, before):
    """New-PlPlan leaves a service that is not installed as it is, in every mode: Palisade does not install services."""
    return t['kind'] == 'Service' and before is not None and not bool(ch.f(before, 'Exists', True))


def plan_count(check, os, states, mode):
    """How many settings New-PlPlan would put in a plan for one check."""
    if not ch.applies(check, os):
        return 0
    n = 0
    for t, before in judged_targets(check, states):
        if t.get('readonly'):
            continue
        desired = ch.desired_state(t, mode, os)
        if desired is None:
            continue
        desired = resolve_type(t, before, desired)
        if not_installed(t, before):
            continue
        if before is not None:
            if mode == 'Recommended':
                if judge(t, before, os, check, states) == 'Pass':
                    continue
            elif ch.state_equal(t, before, desired):
                continue
        n += 1
    return n


def found_state(t):
    """A state for a setting whose Windows default is not documented (services, features, audit policy, log sizes,
    some account policies): one that does not pass, the way tests/Combinations.Tests.ps1 starts such a setting."""
    k = t['kind']
    if k == 'Service':
        return {'Exists': True, 'Start': 'Automatic', 'Status': 'Running'}
    if k == 'Feature':
        return {'Exists': True, 'State': 'Enabled'}
    if k == 'Appx':
        return {'Exists': True, 'State': 'Present'}
    rec = t.get('rec')
    if isinstance(rec, bool):
        return {'Exists': True, 'Value': not rec}
    n = ch.to_number(rec)
    return {'Exists': True, 'Value': None if n is None else (1 if n == 0 else 0)}


def worlds(check, os):
    """Named states of all settings of a check: every setting in the same state, plus one half-hardened mix."""
    targets = ch.check_targets(check)
    if check.get('eval') or not targets:
        return {'any': []}
    stock = [ch.absent_state(t, os) for t in targets]
    stock = [found_state(t) if st is None else st for t, st in zip(targets, stock)]
    out = {'stock': stock}

    def after(mode, base):
        res = []
        for t, s in zip(targets, base):
            d = ch.desired_state(t, mode, os)
            res.append(s if d is None else ch.readback(t, d, os, prior=s, check=False))
        return res
    out['rec'] = after('Recommended', stock)
    out['def'] = after('Default', out['rec'])
    out['off'] = after('Off', out['rec'])
    explicit = []
    for t, s in zip(targets, stock):
        d = ch.desired_state(t, 'Default', os)
        dv = ch.default_effective(t, os)
        if t['kind'] == 'Registry' and d is not None and not d['Exists'] and dv is not None and not isinstance(dv, (list, dict)):
            explicit.append({'Exists': True, 'KeyExists': True, 'Type': t.get('type', 'DWord'), 'Data': dv})
        else:
            explicit.append(s)
    out['explicit'] = explicit
    if len(targets) > 1:
        out['mixed'] = [out['rec'][0]] + stock[1:]
    if any(t.get('local') for t in targets):
        # A policy that is set and wrong over a local value that is right: Windows follows the policy.
        out['policy'] = [{'Exists': True, 'KeyExists': True, 'Type': t['type'], 'Data': 1 if t['rec'] == 0 else 0} if t.get('local') else s
                         for t, s in zip(targets, out['rec'])]
    return out


# ------------------------------------------------------------------ rules on commands
def by_id(cmds, cid):
    return next((c for c in cmds if c['Id'] == cid), None)


def check_shape(where, cmds, glyphs):
    """J3 and J4."""
    if len(cmds) > SLOTS:
        problem('J4', '%s: %d commands for %d slots' % (where, len(cmds), SLOTS))
    labels = [c['Label'] for c in cmds]
    if len(set(labels)) != len(labels):
        problem('J4', '%s: two commands share a label: %r' % (where, labels))
    for c in cmds:
        lab = c['Label']
        core = lab[:-3] if lab.endswith('...') else lab
        if not (8 <= len(lab) <= 48) or core.endswith('.') or not core[:1].isupper() or core != core.strip():
            problem('J3', '%s: label %r is not a short sentence-case phrase' % (where, lab))
        if c['Tier'] == 'None':
            if not lab.startswith('Not '):
                problem('J3', '%s: %r stands for "nothing to run" and must say so' % (where, lab))
        elif not lab.startswith(VERBS):
            problem('J3', '%s: label %r does not start with a verb' % (where, lab))
        if lab.endswith('...') != (c['Tier'] in ('Journal', 'Once')):
            problem('J3', '%s: %r has "..." exactly when a review follows (tier %s)' % (where, lab, c['Tier']))
        if c['Tier'] not in TIERS:
            problem('J3', '%s: unknown tier %r' % (where, c['Tier']))
        if len(c['Explain']) < 30 or not c['Explain'].rstrip().endswith('.') or '  ' in c['Explain']:
            problem('J3', '%s: %r needs an explanation in full sentences: %r' % (where, lab, c['Explain'][-60:]))
        if c['Enabled'] != (not c['Why']):
            problem('J3', '%s: %r is enabled exactly when it has no reason' % (where, lab))
        if c['Why'] and (len(c['Why']) < 15 or not c['Why'].rstrip().endswith('.')):
            problem('J3', '%s: %r has a reason that is not a sentence: %r' % (where, lab, c['Why']))
        if (c['Tier'] == 'None') != (c['Id'] == 'None') or (c['Id'] == 'None' and c['Enabled']):
            problem('J3', '%s: %r: tier None is the statement that nothing runs, and is never enabled' % (where, lab))
        try:
            ok = int(c['Icon'], 16) in glyphs and len(c['Icon']) == 4
        except ValueError:
            ok = False
        if not ok:
            problem('J3', '%s: %r uses icon %r, which pslint has not verified' % (where, lab, c['Icon']))
        if c['Tier'] in ('Journal', 'Once') and TIER_NOTES[c['Tier']] not in c['Explain']:
            problem('J3', '%s: %r changes this PC and must say that a review comes first' % (where, lab))
        if c['Tier'] == 'Windows' and TIER_NOTES['Windows'] not in c['Explain']:
            problem('J3', '%s: %r must say that it only opens Windows' % (where, lab))
        if c['Tier'] == 'Read' and 'Changes nothing.' not in c['Explain']:
            problem('J3', '%s: %r must say that it changes nothing' % (where, lab))


def check_busy(where, idle, busy):
    """J5: the same row, idle and busy."""
    for a, b in zip(idle, busy):
        if a['Id'] != b['Id']:
            problem('J5', '%s: the commands differ in kind between idle and busy' % where)
            return
        if a['Id'] in NEEDS_TASK:
            if b['Enabled']:
                problem('J5', '%s: %s is enabled while a task runs' % (where, a['Id']))
        elif a['Enabled'] != b['Enabled']:
            problem('J5', '%s: %s needs no task but changes with one running' % (where, a['Id']))


MODE_OF = {'Harden': 'Recommended', 'Default': 'Default', 'Off': 'Off'}
FINDING_STATES = ('Fail', 'Warn', 'Pass', 'Info', 'Error', 'N/A', 'NeedsAdmin')


def apply_mode(check, os, states, mode):
    """The states after the plan of one mode was applied: what plan_count counts is what gets written."""
    out = []
    for t, before in zip(ch.check_targets(check), states):
        desired = None if t.get('readonly') else ch.desired_state(t, mode, os)
        if desired is None or (t.get('local') and not bool(ch.f(before, 'Exists', False))):
            out.append(before)
            continue
        desired = resolve_type(t, before, desired)
        if not_installed(t, before):
            out.append(before)
            continue
        if before is not None:
            if mode == 'Recommended':
                if judge(t, before, os, check, states) == 'Pass':
                    out.append(before)
                    continue
            elif ch.state_equal(t, before, desired):
                out.append(before)
                continue
        out.append(ch.readback(t, desired, os, prior=before, check=False))
    return out


SWITCH_TALLY = {}
SWITCH_ROWS = {}


def tip_name(tip):
    """Which entry of $script:PlSwitchText a tip ends with (the Pending sentence can lead any of them)."""
    for k in ('TickRec', 'UntickDefault', 'UntickOff'):
        if SWITCH_TEXT[k] in tip:
            return k
    for k, v in SWITCH_TEXT.items():
        if k != 'Pending' and tip.endswith(v):
            return k
    return 'the reason a command gives'


def check_switch(where, check, os, states, row, is_admin, tally=None):
    """J12: the switch of a setting, and where a flip ends."""
    cmds = check_commands(row, is_admin, False, 'Checks')
    sw = row_switch(row, is_admin)
    if tally is not None:
        name = tip_name(sw['Tip'])
        if sw['Tip'].startswith(SWITCH_TEXT['Pending']):
            name = 'Pending, ' + name
        if is_admin:
            k = ('on ' if sw['On'] else 'off ') + ('switch' if sw['Can'] else name)
            tally[k] = tally.get(k, 0) + 1
        if name not in SWITCH_ROWS or len(row['Targets']) < len(SWITCH_ROWS[name][0]['Targets']):
            SWITCH_ROWS[name] = (copy.deepcopy(row), is_admin)
    if not sw['Tip'] or not sw['Tip'].endswith('.'):
        problem('J12', '%s: the switch says nothing, or not a sentence' % where)
    if sw['Has'] != any(c['Id'] in MODE_OF for c in cmds):
        problem('J12', '%s: the switch and the commands disagree on whether Palisade writes this check' % where)
    info_only = bool(check.get('info'))
    all_pass = bool(row['Targets']) and all(t['Status'] == 'Pass' for t in row['Targets'])
    if sw['On'] != (not info_only and (row['Status'] == 'Pass' or all_pass)):
        problem('J12', '%s: the tick box is %s, status %s, every setting passes: %s' % (where, 'on' if sw['On'] else 'off', row['Status'], all_pass))
    if sw['Can'] and not is_admin:
        problem('J12', '%s: a session without administrator rights has a switch' % where)
    harden = by_id(cmds, 'Harden')
    if not sw['Can']:
        if sw['Id']:
            problem('J12', '%s: a switch that cannot be clicked names the command %s' % (where, sw['Id']))
        if not is_admin or info_only or not sw['Has']:
            return sw
        if not sw['On'] and harden is not None and harden['Enabled']:
            problem('J12', '%s: can be hardened in one step and has no switch (%s)' % (where, sw['Tip'][:60]))
        if sw['On']:
            # Judged by the model itself: which single command would end with the tick box off?
            real = []
            for cid in ('Default', 'Off'):
                c = by_id(cmds, cid)
                if c is None or not c['Enabled'] or c['Tier'] != 'Journal':
                    continue
                after = build_row(check, os, apply_mode(check, os, states, MODE_OF[cid]), is_admin=is_admin, runtime='Pass')
                if not row_switch(after, is_admin)['On']:
                    real.append(cid)
            if len(real) == 1:
                problem('J12', '%s: %s alone would switch this off, and the row has no switch (%s)' % (where, real[0], sw['Tip'][:60]))
            name = tip_name(sw['Tip'])
            dflt = by_id(cmds, 'Default')
            off = by_id(cmds, 'Off')
            if name == 'NoOff' and not (dflt is not None and dflt['Enabled'] and not real and not (off is not None and off['Enabled'])):
                problem('J12', '%s: the tick box says the Windows default also passes, and the model disagrees' % where)
            if name == 'AtDefault' and row.get('DefaultState') == 'Changed':
                problem('J12', '%s: the tick box says this is the Windows default, and the row says it was changed' % where)
            if name == 'Two' and len(real) != 2:
                problem('J12', '%s: the tick box says there are two ways off, the model finds %d' % (where, len(real)))
        return sw
    c = by_id(cmds, sw['Id'])
    if c is None or not c['Enabled'] or not (c['Tier'] == 'Journal' or (sw['Id'] == 'Harden' and c['Tier'] == 'Once')):
        problem('J12', '%s: the switch names %s, which is not an enabled command it may run' % (where, sw['Id']))
        return sw
    if sw['On'] == (sw['Id'] == 'Harden'):
        problem('J12', '%s: the switch is %s and runs %s' % (where, 'on' if sw['On'] else 'off', sw['Id']))
    if c['Explain'] not in sw['Tip']:
        problem('J12', '%s: the switch does not say what its command writes' % where)
    after = build_row(check, os, apply_mode(check, os, states, MODE_OF[sw['Id']]), is_admin=is_admin, runtime='Pass')
    if row_switch(after, is_admin)['On'] == sw['On']:
        problem('J12', '%s: %s does not flip the switch (status %s before, %s after)' % (where, sw['Id'], row['Status'], after['Status']))
    return sw


def check_finding_routes(collect=None):
    """J13: the route to the items of a finding, in every status its check can have."""
    n = 0
    for check in CAT['checks']:
        if check.get('eval') != 'Test-PlInventoryFinding':
            continue
        for status in FINDING_STATES:
            row = {'Id': check['id'], 'Status': status, 'Current': 'what the evaluator found', 'CanHarden': False, 'CanDefault': False, 'CanOff': False,
                   'DefaultState': 'Unknown', 'Targets': []}
            cmds = check_commands(row, True, False, 'Checks')
            c = by_id(cmds, 'ShowItems')
            n += 1
            where = '%s status %s' % (check['id'], status)
            if c is None:
                problem('J13', '%s: no command shows the items of this finding' % where)
                continue
            if c['Enabled'] != (status in ('Fail', 'Warn')):
                problem('J13', '%s: Show the flagged items enabled=%s' % (where, c['Enabled']))
            if not c['Enabled'] and (len(c['Why']) < 20 or not c['Why'].endswith('.')):
                problem('J13', '%s: no reason why there is nothing to show' % where)
            sw = row_switch(row, True)
            if sw['Has'] or sw['Can'] or sw['On'] != (status == 'Pass') or not sw['Tip']:
                problem('J12', '%s: a check Palisade only reads has a switch, or its tick box does not follow the status' % where)
            if collect is not None and check['id'] == 'PERS-ASEP':
                collect(row)
    return n


def run_checks(os_variants, glyphs, collect=None):
    """J1, J2, J5, J6, J7, J12 over every check, variant, state and session; returns how many rows were judged."""
    judged = 0
    modes = (('Rec', 'Harden', 'Recommended'), ('Def', 'Default', 'Default'), ('Off', 'Off', 'Off'))
    for check in CAT['checks']:
        cid = check['id']
        for os in os_variants:
            for wname, states in sorted(worlds(check, os).items()):
                for runtime in (('Pass', 'Warn') if check.get('runtimeFn') and (wname == 'rec' or (wname == 'stock' and check.get('runtimeDefault'))) else ('Pass',)):
                    for is_admin in (True, False):
                        row = build_row(check, os, states, is_admin=is_admin, runtime=runtime)
                        where = '%s %s/%s %s%s%s' % (cid, os['build'], os['family'], wname, '' if is_admin else ' not-admin', '' if runtime == 'Pass' else ' runtime-' + runtime)
                        cmds = check_commands(row, is_admin=is_admin, busy=False, frm='Checks')
                        busy = check_commands(row, is_admin=is_admin, busy=True, frm='Checks')
                        judged += 1
                        check_shape(where, check_commands(row, is_admin=is_admin, busy=False, frm='Top'), glyphs)
                        check_busy(where, cmds, busy)
                        can_write = changeable(check)
                        readable = row['Status'] not in ('N/A', 'NeedsAdmin')
                        if can_write:
                            for mode, cmd_id, plan_mode in modes:
                                c = by_id(cmds, cmd_id)
                                n = plan_count(check, os, states, plan_mode) if readable else 0
                                if mode == 'Off' and not row['CanOff']:
                                    if c is not None or n:
                                        problem('J1', '%s: a check without an off value offers Off, or its plan holds %d change(s)' % (where, n))
                                    continue
                                if c is None:
                                    problem('J2', '%s: a check Palisade writes has no %s command' % (where, cmd_id))
                                    continue
                                if c['Enabled'] != (n > 0):
                                    problem('J1', '%s: %s enabled=%s but its plan holds %d change(s) (%s)' % (where, cmd_id, c['Enabled'], n, c['Why']))
                                rows = [t for t in row['Targets'] if not t['Readonly']]
                                if c['Enabled'] and len(rows) == 1:
                                    val = rows[0][WRITE_MODES[mode]['Value']]
                                    if limit_text(val, 160) not in c['Explain'] or rows[0]['Location'] not in c['Explain']:
                                        problem('J6', '%s: %s does not name the value it writes and where' % (where, cmd_id))
                                appx = any(t['Kind'] in ONCE_KINDS and t.get(WRITE_MODES[mode]['Flag']) for t in rows)
                                if (c['Tier'] == 'Once') != appx:
                                    problem('J7', '%s: %s tier %s, removes an app package: %s' % (where, cmd_id, c['Tier'], appx))
                        else:
                            if any(by_id(cmds, i) for i in ('Harden', 'Default', 'Off')):
                                problem('J2', '%s: a check Palisade only reads offers a write' % where)
                            if not any(c['Id'] in ('Route', 'ShowItems', 'None') and c['Explain'] for c in cmds):
                                problem('J2', '%s: a check Palisade only reads has no route' % where)
                        if by_id(cmds, 'Recheck') is None:
                            problem('J2', '%s: no Check again' % where)
                        if not check.get('eval') and row['Targets']:
                            check_switch(where, check, os, states, row, is_admin, SWITCH_TALLY if collect is not None else None)
                        elif row_switch(row, is_admin)['Can']:
                            problem('J12', '%s: a row without settings has a switch' % where)
                        if collect is not None:
                            collect(cid, os, wname, runtime, is_admin, row, cmds, busy)
    return judged


# ------------------------------------------------------------------ inventory, journal, routes, slots
def inventory_source():
    inv = SRC['60_inventory.ps1']
    kinds = sorted(set(re.findall(r"New-PlInvItem -Kind '(\w+)'", inv)))
    labels = sorted(set(re.findall(r"Label = '((?:[^']|'')*)'", inv)) | set(re.findall(r"New-Pl(?:Reg|Removal)Action -Label '((?:[^']|'')*)'", inv)))
    enabling = re.findall(r"Label = '(Enable[^']*)'[^\n]*?Note = '([^']*)'", inv)
    return kinds, labels, enabling


def sample_items(kinds, labels):
    """Synthetic inventory items: every kind without an action, and every action label on the kind it belongs to."""
    items = []
    for k in kinds:
        items.append({'Kind': k, 'Name': k + ' sample', 'Path': 'C:\\Program Files\\Sample\\sample.exe', 'Actions': [], 'FindingText': '', 'Related': ''})
        items.append({'Kind': k, 'Name': k + ' no path', 'Path': '', 'Actions': [], 'FindingText': 'PERS-TASKS, NOT-A-CHECK', 'Related': ''})
    for lab in labels:
        kind = 'Service' if 'service' in lab.lower() else ('Task' if 'task' in lab.lower() else ('FirewallRule' if 'firewall' in lab.lower() else 'Persistence'))
        note = 'LOWERS PROTECTION: Re-enables something that was disabled.' if lab.startswith('Enable') else ('This is a Windows component; disabling it can break features' if kind == 'Service' else '')
        items.append({'Kind': kind, 'Name': lab + ' sample', 'Path': 'C:\\Windows\\System32\\svchost.exe',
                      'Actions': [{'Label': lab, 'Note': note, 'Title': lab, 'CheckId': 'PERS-SERVICES'}], 'FindingText': 'PERS-SERVICES', 'Related': ''})
    items.append({'Kind': 'StoreApp', 'Name': 'Sample.App', 'Path': 'C:\\Program Files\\WindowsApps\\Sample.App_1.0.0.0_x64__abc',
                  'Actions': [{'Label': 'Remove app', 'Note': 'Removes the app for every user of this PC and from the image for new users.', 'Title': 'Remove the app Sample.App',
                               'CheckId': 'EXEC-STOREAPPS', 'Target': {'kind': 'Appx', 'name': 'Sample.App'}, 'Desired': {'Exists': True, 'State': 'Absent'}}],
                  'FindingText': 'EXEC-STOREAPPS, UPD-EOLSOFT', 'Related': ''})
    gone = {'Exists': True, 'State': 'Absent'}
    items.append({'Kind': 'Process', 'Name': 'sample.exe', 'Path': 'C:\\Users\\u\\AppData\\Local\\Temp\\sample.exe', 'FindingText': 'RA-RMM', 'Related': '',
                  'Actions': [{'Label': 'End process', 'Note': 'The journal entry keeps its command line, its program file and its parent', 'Title': 'End the process sample.exe (PID 4321)',
                               'CheckId': '', 'Target': {'kind': 'Process', 'pid': 4321, 'started': '639000000000000000', 'name': 'sample.exe'}, 'Desired': {'Exists': True, 'State': 'Ended'}}]})
    items.append({'Kind': 'Listener', 'Name': 'TCP 4444 - sample.exe', 'Path': 'C:\\Users\\u\\sample.exe', 'FindingText': 'PERS-LISTENERS', 'Related': '',
                  'Actions': [{'Label': 'End process', 'Note': 'The journal entry keeps its command line, its program file and its parent', 'Title': 'End the process sample.exe (PID 4321)',
                               'CheckId': 'PERS-LISTENERS', 'Target': {'kind': 'Process', 'pid': 4321, 'started': '639000000000000000', 'name': 'sample.exe'}, 'Desired': {'Exists': True, 'State': 'Ended'}}]})
    items.append({'Kind': 'WMI', 'Name': 'CommandLineEventConsumer Updater', 'Path': '', 'FindingText': 'PERS-WMI', 'Related': '',
                  'Actions': [{'Label': 'Remove WMI subscription', 'Note': 'The consumer, its bindings and the filters nothing else uses are removed; the journal entry keeps the full definition',
                               'Title': 'Remove the WMI subscription Updater', 'CheckId': 'PERS-WMI', 'Target': {'kind': 'WmiSub', 'class': 'CommandLineEventConsumer', 'name': 'Updater'}, 'Desired': gone}]})
    items.append({'Kind': 'Share', 'Name': 'Public', 'Path': 'C:\\Share', 'FindingText': 'NET-SHARES', 'Related': '',
                  'Actions': [{'Label': 'Stop sharing', 'Note': 'The journal entry keeps the folder, the description and the permissions', 'Title': 'Stop sharing Public',
                               'CheckId': 'NET-SHARES', 'Target': {'kind': 'Share', 'name': 'Public'}, 'Desired': gone}]})
    items.append({'Kind': 'Autorun', 'Name': 'run.vbs', 'Path': 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.vbs', 'FindingText': 'PERS-RUNKEYS', 'Related': '',
                  'Actions': [{'Label': 'Move to quarantine', 'Note': 'Nothing is deleted: the file is kept in the Quarantine folder of Palisade and can be put back from the Changes tab',
                               'Title': 'Move run.vbs out of the Startup folder', 'CheckId': 'PERS-RUNKEYS',
                               'Target': {'kind': 'StartupFile', 'path': 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.vbs'}, 'Desired': gone}]})
    items.append({'Kind': 'Service', 'Name': 'two actions', 'Path': 'C:\\x\\y.exe', 'Actions': [{'Label': 'Stop and disable service', 'Note': ''}, {'Label': 'Set service to Manual', 'Note': ''}],
                  'FindingText': 'PERS-SERVICES, PRIV-UNQUOTED, PRIV-SVCACL', 'Related': ''})
    items.append({'Kind': 'Policy', 'Name': 'EnableMulticast = 1', 'Path': '', 'Actions': [], 'FindingText': 'PERS-POLICY', 'Related': 'NET-LLMNR'})
    items.append({'Kind': 'Unlisted', 'Name': 'a kind no table knows', 'Path': '', 'Actions': [], 'FindingText': '', 'Related': ''})
    return items


def sample_entries():
    def row(result='Applied', reversible=True, changed=True, trusted=True, before_data='1', after_data='0', check='NET-LLMNR'):
        e = {'id': 'e1', 'time': '2026-12-01T10:00:00Z', 'result': result, 'reversible': reversible, 'changed': changed, 'checkId': check,
             'before': {'Exists': True, 'Type': 'DWord', 'Data': before_data}, 'after': {'Exists': True, 'Type': 'DWord', 'Data': after_data}}
        return {'Time': e['time'], 'Action': 'Harden', 'CheckId': check, 'Location': 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast',
                'Before': 'REG_DWORD ' + str(before_data), 'After': 'REG_DWORD ' + str(after_data), 'ReadBack': 'REG_DWORD ' + str(after_data), 'Result': result,
                'Reversible': reversible, 'Trusted': trusted, 'Record': {'Trusted': trusted, 'Line': 3, 'Entry': e}}
    return [row(), row(reversible=False), row(result='Failed', changed=False), row(result='Failed', changed=True), row(before_data='<redacted>'),
            row(after_data='<redacted>'), row(trusted=False), row(check='NO-SUCH-CHECK'), row(check=''), row(before_data='x' * 300)]


def entry_restore_refused(e):
    """The entry-only skip rules of New-PlPlanFromJournal for Mode Restore, in its order."""
    if not e.get('reversible', True):
        return True
    if e.get('result') == 'Failed' and not e.get('changed', False):
        return True
    return str((e.get('before') or {}).get('Data', '')) == '<redacted>'


def run_static(glyphs):
    kinds, labels, enabling = inventory_source()
    # J8
    for lab in labels:
        if lab not in ACTION_EFFECTS:
            problem('J8', 'action label %r has no side-effect text in $script:PlActionEffects' % lab)
    for lab in ACTION_EFFECTS:
        if lab not in labels:
            problem('J8', '$script:PlActionEffects describes %r, which no collector offers' % lab)
    for k in kinds:
        if k not in KIND_ROUTES:
            problem('J8', 'inventory kind %s has no route in $script:PlKindRoutes' % k)
    for k in KIND_ROUTES:
        if k not in kinds:
            problem('J8', '$script:PlKindRoutes has a route for %s, which no collector lists' % k)
    if len(enabling) < 2:
        problem('J8', 'expected an enabling action for services and for tasks, found %d' % len(enabling))
    for lab, note in enabling:
        if not note.startswith('LOWERS PROTECTION: '):
            problem('J8', 'enabling action %r is not reviewed as lowering protection' % lab)
    items = sample_items(kinds, labels)
    for it in items:
        where = 'inventory %s' % it['Name']
        idle, busy = inv_commands(it), inv_commands(it, busy=True)
        check_shape(where, idle, glyphs)
        check_shape(where, inv_commands(it, is_admin=False), glyphs)
        check_busy(where, idle, busy)
        acts = [c for c in idle if c['Id'] == 'Action']
        if [c['Label'] for c in acts] != [a['Label'] + '...' for a in it['Actions']]:
            problem('J8', '%s: actions are not offered as label + "..."' % where)
        if not any(c['Id'] in ('Action', 'ShowCheck', 'Route', 'None') for c in idle):
            problem('J2', '%s: no way to change it and no sentence saying why' % where)
        for c, a in zip(acts, it['Actions']):
            tk = str((a.get('Target') or {}).get('kind', ''))
            once = tk in ONCE_KINDS
            if (c['Tier'] == 'Once') != once:
                problem('J7', '%s: action %s has tier %s; the journal cannot undo it: %s' % (where, a['Label'], c['Tier'], once))
            if once and ONCE_NOTES.get(tk, '') not in c['Explain']:
                problem('J7', '%s: action %s does not say how to get back what it removes' % (where, a['Label']))
        for c in idle:
            if c['Id'] == 'ShowCheck' and c['Arg']['CheckId'].upper() not in INDEX:
                problem('J8', '%s: leads to a check that does not exist' % where)
    # J11 and the other journal rows
    entries = sample_entries()
    for r in entries:
        where = 'entry %s/%s' % (r['Result'], r['Before'][:20])
        idle, busy = entry_commands(r), entry_commands(r, busy=True)
        check_shape(where, idle, glyphs)
        check_shape(where, entry_commands(r, is_admin=False), glyphs)
        check_busy(where, idle, busy)
        if by_id(idle, 'Restore')['Enabled'] == entry_restore_refused(r['Record']['Entry']):
            problem('J11', '%s: Restore enabled=%s against the plan rule' % (where, by_id(idle, 'Restore')['Enabled']))
    batches = [{'Batch': 'b1', 'Time': 't', 'Source': 'Harden selected', 'Action': 'Harden', 'Count': 2, 'Applied': 2, 'NotEffective': 0, 'Failed': 0, 'Trusted': True,
                'Computer': 'PC', 'User': 'u', 'Records': [entries[0]['Record'], entries[1]['Record']]},
               {'Batch': 'b2', 'Time': 't', 'Source': 'x', 'Action': 'Harden', 'Count': 0, 'Applied': 0, 'NotEffective': 0, 'Failed': 0, 'Trusted': True, 'Computer': 'PC', 'User': 'u', 'Records': []}]
    for b in batches:
        idle, busy = batch_commands(b), batch_commands(b, busy=True)
        check_shape('batch ' + b['Batch'], idle, glyphs)
        check_busy('batch ' + b['Batch'], idle, busy)
        if by_id(idle, 'Restore')['Enabled'] != (len(b['Records']) > 0):
            problem('J11', 'batch %s: Restore enabled against its content' % b['Batch'])
    drifts = [{'Change': 'Changed', 'Area': 'Registry', 'Setting': 'HKLM\\x\\y', 'Reference': '0', 'Current': '1', 'CheckId': 'NET-LLMNR'},
              {'Change': 'Only here', 'Area': 'Service', 'Setting': 'Service|FOO', 'Reference': '', 'Current': 'Manual', 'CheckId': ''}]
    for d in drifts:
        check_shape('drift ' + d['Setting'], drift_commands(d), glyphs)
    # J9: routes against the forms Start-PlRoute opens (its -cmatch patterns, read from the source)
    body = re.search(r'function Start-PlRoute \{(.*?)\n\}', GUI_SRC, re.S).group(1)
    forms = [re.compile(p) for p in re.findall(r"-cmatch '([^']+)'", body)]
    forms = [f for f in forms if f.pattern.startswith('^')]
    if len(forms) != 5:
        problem('J9', 'Start-PlRoute should open five forms of target, found %d' % len(forms))
    tools = re.search(r"^\$script:PlRouteTools = @\(([^)]*)\)", GUI_SRC, re.M)
    tools = set(re.findall(r"'([^']+)'", tools.group(1))) if tools else set()
    named = set(t for who, t in [(c['id'], r['t']) for c in CAT['checks'] for r in c.get('routes', [])] + [(k, v['t']) for k, v in KIND_ROUTES.items()] if t.endswith(('.msc', '.exe')))
    if tools != named:
        problem('J9', 'the tools Start-PlRoute may open differ from the tools the routes name: only in the list %s, only in the routes %s' % (sorted(tools - named), sorted(named - tools)))
    targets = [(c['id'], r['t']) for c in CAT['checks'] for r in c.get('routes', [])] + [('kind ' + k, v['t']) for k, v in KIND_ROUTES.items()]
    for who, t in targets:
        if t in ('none', 'tab:inventory'):
            continue
        if sum(1 for f in forms if f.match(t)) != 1:
            problem('J9', '%s: Start-PlRoute cannot open %r' % (who, t))
        if t.startswith('ms-settings:') and t[12:] not in routes_src.SETTINGS_PAGES:
            problem('J9', '%s: %s is not on the documented list of Settings pages' % (who, t))
    for k, v in KIND_ROUTES.items():
        if sorted(v) != ['l', 't', 'x'] or not routes_src.TARGET_RE.match(v['t']):
            problem('J9', 'kind route %s is malformed' % k)
    # J10: slots of the details window
    m = re.search(r"\$script:PlItemXaml\s*=\s*@'\n(.*?)\n'@", GUI_SRC, re.S)
    names = set(re.findall(r'x:Name="(\w+)"', m.group(1))) if m else set()
    want = {'TxtItemTitle', 'TxtItemSub', 'TxtItemDetail', 'TxtItemHint', 'BtnItemCopy', 'BtnItemClose'}
    for n in range(1, SLOTS + 1):
        want |= {'BtnItemAct%d' % n, 'TxtItemIcon%d' % n, 'TxtItemLabel%d' % n, 'TxtItemWhy%d' % n}
    for n in range(1, 4):
        want |= {'TxtItemK%d' % n, 'TxtItemV%d' % n}
    if names != want:
        problem('J10', 'details window controls differ from what the code fills: missing %s, extra %s' % (sorted(want - names), sorted(names - want)))
    for grid in re.findall(r"(\w+) = '(?:Check|Inventory|Entry|Batch|Drift)'", re.search(r'^\$script:PlGridKinds = @\{(.*?)\}', GUI_SRC, re.M).group(1)):
        if not re.search(r'<DataGrid x:Name="%s"' % grid, GUI_SRC):
            problem('J10', 'PlGridKinds names %s, which is not a list of the window' % grid)
    return items, entries, batches, drifts


# ------------------------------------------------------------------ wrong variants
def wrong_variants(os_variants, glyphs):
    """Each variant replaces one function with a plausible wrong one; the named rule must then fail."""
    global write_command, check_commands, inv_commands, entry_commands, row_switch, route_command
    good = (write_command, check_commands, inv_commands, entry_commands, row_switch, route_command)
    caught = []

    def run(name, expect):
        before = len(problems)
        run_checks(os_variants[:4], glyphs)
        check_finding_routes()
        run_static(glyphs)
        classes = sorted(set(c for c, m in problems[before:]))
        del problems[before:]
        if expect not in classes:
            problem('W', 'wrong variant %s is not caught by %s (it broke: %s)' % (name, expect, classes or 'nothing'))
        else:
            caught.append(name)

    def w1(row, rows, mode, block='', is_admin=True):      # judged by the check's status, not by its settings
        c = good[0](row, rows, mode, block, is_admin)
        if mode == 'Rec' and not block:
            ok = bool(row.get('CanHarden')) and row['Status'] != 'Pass'
            c.update(Enabled=ok, Why='' if ok else 'Already at the recommended value.')
        return c
    write_command = w1
    run('W1 Harden judged by the status of the check', 'J1')

    def w2(row, rows, mode, block='', is_admin=True):      # judged by the "Vs default" column
        c = good[0](row, rows, mode, block, is_admin)
        if mode == 'Def' and not block:
            ok = bool(row.get('CanDefault')) and row.get('DefaultState') != 'Default'
            c.update(Enabled=ok, Why='' if ok else 'Already at the Windows default.')
        return c
    write_command = w2
    run('W2 Default judged by the Vs default column', 'J1')
    write_command = good[0]

    def w3(row, is_admin=True, busy=False, frm='Checks'):  # Off offered for every check
        row2 = dict(row, CanOff=True)
        return good[1](row2, is_admin, busy, frm)
    check_commands = w3
    run('W3 Off offered for a check without an off value', 'J1')

    def w4(row, is_admin=True, busy=False, frm='Checks'):  # a running task ignored
        return good[1](row, is_admin, False, frm)
    check_commands = w4
    run('W4 a running task is ignored', 'J5')

    def w5(row, is_admin=True, busy=False, frm='Checks'):  # routes dropped: a read-only check gets only Check again
        return [c for c in good[1](row, is_admin, busy, frm) if c['Id'] not in ('Route', 'ShowItems', 'None')]
    check_commands = w5
    run('W5 a check Palisade only reads has no route', 'J2')
    check_commands = good[1]

    def w6(item, is_admin=True, busy=False):               # actions offered without the "..." of a review
        out = good[2](item, is_admin, busy)
        for c in out:
            if c['Id'] == 'Action':
                c['Label'] = c['Label'][:-3]
        return out
    inv_commands = w6
    run('W6 an action that opens a review has no "..."', 'J3')

    def w8(item, is_admin=True, busy=False):               # ending a process offered as something the journal undoes
        out = good[2](item, is_admin, busy)
        for c in out:
            if c['Id'] == 'Action' and str((c['Arg']['Action'].get('Target') or {}).get('kind', '')) == 'Process':
                c['Tier'] = 'Journal'
        return out
    inv_commands = w8
    run('W8 ending a process is offered as undoable', 'J7')
    inv_commands = good[2]

    def w7(row, is_admin=True, busy=False):                # a change that cannot be undone offers Restore
        out = good[3](row, is_admin, busy)
        r = by_id(out, 'Restore')
        if not busy:
            r.update(Enabled=True, Why='')
        return out
    entry_commands = w7
    run('W7 Restore offered for a change that cannot be undone', 'J11')
    entry_commands = good[3]

    def w9(row, is_admin=True):                            # the rule Quick hardening had: off value if there is one, else the default
        sw = good[4](row, is_admin)
        if sw['On'] and sw['Has'] and is_admin and not sw['Can'] and row['Status'] == 'Pass' and (row.get('CanOff') or row.get('CanDefault')):
            cid = 'Off' if row.get('CanOff') else 'Default'
            c = by_id(check_commands(row, is_admin, False, 'Checks'), cid)
            sw.update(Can=True, Id=cid, Tip=SWITCH_TEXT['Untick' + cid] + ' ' + (c['Explain'] if c else ''))
        return sw
    row_switch = w9
    run('W9 untick offered whenever a default or an off value exists', 'J12')

    def w10(row, is_admin=True):                           # the default counted unless the Vs default column says Default
        sw = good[4](row, is_admin)
        if sw['On'] and sw['Has'] and is_admin and not sw['Can'] and row.get('DefaultState') != 'Default':
            c = by_id(check_commands(row, is_admin, False, 'Checks'), 'Default')
            if c is not None and c['Enabled'] and c['Tier'] == 'Journal':
                sw.update(Can=True, Id='Default', Tip=SWITCH_TEXT['UntickDefault'] + ' ' + c['Explain'])
        return sw
    row_switch = w10
    run('W10 the Windows default counted as off although it also passes', 'J12')

    def w12(row, is_admin=True):                           # the tick box follows the status alone
        sw = good[4](row, is_admin)
        if sw['On'] and row['Status'] != 'Pass':
            sw.update(On=False, Can=False, Id='', Tip=SWITCH_TEXT['Review'])
        return sw
    row_switch = w12
    run('W12 a setting that waits for a restart shows as not set', 'J12')

    def w13(row, is_admin=True):                           # a switch without administrator rights
        return good[4](row, True)
    row_switch = w13
    run('W13 a switch in a session that cannot write', 'J12')

    def w14(row, is_admin=True):                           # no switch-off at all: every ticked box is locked
        sw = good[4](row, is_admin)
        if sw['On'] and sw['Can']:
            sw.update(Can=False, Id='', Tip=SWITCH_TEXT['NoOff'])
        return sw
    row_switch = w14
    run('W14 a setting that can be switched off has no switch', 'J12')
    row_switch = good[4]

    def w11(route, check_id='', status=''):                # the route to the items offered whatever the scan found
        return good[5](route, check_id, '')
    route_command = w11
    run('W11 Show the flagged items offered with nothing flagged', 'J13')
    write_command, check_commands, inv_commands, entry_commands, row_switch, route_command = good
    return caught


# ------------------------------------------------------------------ corpus
def strip_cmd(c):
    return {'Id': c['Id'], 'Label': c['Label'], 'Explain': c['Explain'], 'Icon': c['Icon'], 'Tier': c['Tier'], 'Enabled': c['Enabled'], 'Why': c['Why'],
            'ArgKeys': sorted(c['Arg'])}


def write_corpus(check_cases, items, entries, batches, drifts):
    cases = []
    for (row, is_admin, busy, frm) in check_cases:
        sw = row_switch(row, is_admin)
        cases.append({'Kind': 'Check', 'IsAdmin': is_admin, 'Busy': busy, 'From': frm, 'Row': row, 'Expect': [strip_cmd(c) for c in check_commands(row, is_admin, busy, frm)],
                      'Switch': {'Has': sw['Has'], 'On': sw['On'], 'Can': sw['Can'], 'Id': sw['Id'], 'Tip': sw['Tip']}})
    for it in items:
        for is_admin, busy in ((True, False), (False, False), (True, True)):
            cases.append({'Kind': 'Inventory', 'IsAdmin': is_admin, 'Busy': busy, 'From': '', 'Row': it, 'Expect': [strip_cmd(c) for c in inv_commands(it, is_admin, busy)]})
    for r in entries:
        for is_admin, busy in ((True, False), (False, True)):
            cases.append({'Kind': 'Entry', 'IsAdmin': is_admin, 'Busy': busy, 'From': '', 'Row': r, 'Expect': [strip_cmd(c) for c in entry_commands(r, is_admin, busy)]})
    for b in batches:
        for is_admin, busy in ((True, False), (False, True)):
            cases.append({'Kind': 'Batch', 'IsAdmin': is_admin, 'Busy': busy, 'From': '', 'Row': b, 'Expect': [strip_cmd(c) for c in batch_commands(b, is_admin, busy)]})
    for d in drifts:
        cases.append({'Kind': 'Drift', 'IsAdmin': True, 'Busy': False, 'From': '', 'Row': d, 'Expect': [strip_cmd(c) for c in drift_commands(d)]})
    out = {'schema': 1, 'slots': SLOTS, 'cases': cases}
    path = ROOT / 'tests' / 'item_corpus.json'
    data = json.dumps(out, indent=None, separators=(',', ':'), ensure_ascii=True)
    path.write_bytes((data + '\n').encode('ascii'))
    return len(cases), len(data)


def main():
    t0 = time.time()
    glyphs = set(pslint.ICON_GLYPHS)
    os_variants = [{'build': b, 'ubr': 6466 if b == 19045 else 99999, 'family': fam, 'domain': dom, 'defender': True, 'winfw': True, 'mdm': False}
                   for b in (19045, 26100, 26200) for fam in ('Home', 'Enterprise') for dom in (False, True)]
    picked = {}

    def collect(cid, os, wname, runtime, is_admin, row, cmds, busy):
        # One case per distinct outcome: which commands exist, which are enabled, and the reason for each that
        # is not. Small rows are preferred, so the corpus stays readable.
        sig = (tuple((c['Id'], c['Enabled'], c['Why'][:40], c['Tier'], c['Explain'][:18]) for c in cmds), is_admin)
        size = len(row['Targets'])
        if sig not in picked or size < picked[sig][0]:
            picked[sig] = (size, cid, copy.deepcopy(row), is_admin)

    judged = run_checks(os_variants, glyphs, collect)
    finding_rows = []
    routes = check_finding_routes(finding_rows.append)
    items, entries, batches, drifts = run_static(glyphs)
    caught = wrong_variants(os_variants, glyphs)
    check_cases = []
    for sig, (size, cid, row, is_admin) in sorted(picked.items(), key=lambda kv: (kv[1][1], str(kv[0]))):
        check_cases.append((row, is_admin, False, 'Checks'))
    # The same rows from another list and with a task running, for a spread of them.
    for i, (row, is_admin, busy, frm) in enumerate(list(check_cases)):
        if i % 7 == 0:
            check_cases.append((row, is_admin, True, 'Top'))
    # One row for every outcome of the switch, so the replay in PowerShell meets each sentence it can say.
    for name, (row, is_admin) in sorted(SWITCH_ROWS.items()):
        check_cases.append((row, is_admin, False, 'Checks'))
    for row in finding_rows:
        check_cases.append((row, True, False, 'Checks'))
    long_row = copy.deepcopy(next(r for r, a, b, f in check_cases if len(r['Targets']) == 1 and r['Targets'][0]['ToRec']))
    long_row['Targets'][0]['Recommended'] = 'R' * 400
    long_row['Targets'][0]['Current'] = 'C' * 161
    check_cases.append((long_row, True, False, 'Checks'))
    err_row = copy.deepcopy(long_row)
    err_row['Targets'][0].update(Status='Error', ToRec=False, ToDef=False)
    err_row['Status'] = 'Error'
    check_cases.append((err_row, True, False, 'Checks'))
    unk_row = copy.deepcopy(long_row)
    unk_row['Targets'][0].update(ToDef=None, Recommended='', Default='')
    check_cases.append((unk_row, True, False, 'Checks'))
    unread = {'Id': long_row['Id'], 'Status': 'Error', 'Current': 'Access is denied', 'CanHarden': False, 'CanDefault': False, 'CanOff': False, 'DefaultState': 'Unknown', 'Targets': []}
    check_cases.append((unread, True, False, 'Checks'))
    check_cases.append(({'Id': 'NOT-IN-CATALOG', 'Status': 'Fail', 'Current': 'x', 'CanHarden': False, 'CanDefault': False, 'CanOff': False, 'DefaultState': 'Unknown', 'Targets': []}, True, False, 'Drift'))
    glyph_note = '%d icons' % len(set(c['Icon'] for case in check_cases for c in check_commands(case[0], case[1], case[2], case[3])))
    line = ('item harness: %d check rows (%d checks x %d Windows variants x states x elevated or not), %d inventory items, %d journal rows, %d differences; '
            '%d finding routes; 13 rules; %d of 14 wrong variants caught; %s' % (judged, len(CAT['checks']), len(os_variants), len(items), len(entries) + len(batches), len(drifts), routes, len(caught), glyph_note))
    on = sum(n for k, n in SWITCH_TALLY.items() if k.endswith(' switch'))
    line += '; switch: %d of %d elevated rows of checks Palisade writes can be flipped' % (on, sum(n for k, n in SWITCH_TALLY.items() if not k.endswith(' ReadOnly')))
    if '--tally' in sys.argv:
        for k, n in sorted(SWITCH_TALLY.items(), key=lambda kv: -kv[1]):
            print('  %6d  %s' % (n, k))
    if '--corpus' in sys.argv:
        n, size = write_corpus(check_cases, items, entries, batches, drifts)
        line += '; corpus: %d cases -> item_corpus.json (%d bytes)' % (n, size)
    print(line)
    uniq = sorted(set(problems))
    for cls, msg in uniq[:60]:
        print('PROBLEM %s %s' % (cls, msg))
    if len(uniq) > 60:
        print('... and %d more' % (len(uniq) - 60))
    print('%d problem(s) in %.1fs' % (len(uniq), time.time() - t0))
    sys.exit(1 if uniq else 0)


if __name__ == '__main__':
    main()
