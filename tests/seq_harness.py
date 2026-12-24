#!/usr/bin/env python3
"""
Sequence harness: Palisade's change engine with its operations in every order.

tests/combo_harness.py takes each check once through harden -> restore -> replay from a stock system. This
harness asks what happens when the operations are combined: two batches on the same setting, a restore of a
batch that is not the last one, a restore of a restore, a replay after a restore, the same restore twice, a
setting changed outside Palisade between two batches, and a setting changed between the review and the
apply. It is a port of the planning and apply logic (New-PlPlan, Invoke-PlPlan, New-PlPlanFromJournal) on
top of the state functions combo_harness.py already ports, run over every sequence of operations up to a
length, with these invariants:

  Q1  after a hardening batch, every setting of its checks passes
  Q2  the journal grows by exactly the changes that were written (not by "already set" rows), each entry
      holds the state read when the change was applied (not when it was planned) and the state read back
  Q3  restoring the batch that was just applied returns every setting it touched to what it was
  Q4  the same restore a second time changes nothing and applies nothing
  Q5  replaying a batch right after it was applied changes nothing
  Q6  undoing every batch, newest first, returns each setting a batch touched to its value before the first
      batch that touched it
  Q7  restoring all batches in one plan ends in the same state as undoing them one by one, newest first
  Q8  a restore is itself a batch: restoring it brings back what it undid
  Q9  in a restore or replay of this computer's own journal every row that can be applied starts ticked
      (the row that lowers protection too, with its warning); from a change file the rows that lower
      protection start unticked
  Q10 a replay sets every setting of the batch to the value that batch requested
  Q11 a restore or replay never takes a setting from passing to failing unless its row carried the warning,
      also when the setting changed between the review and the apply (then the change is not made)

Three wrong variants of the port must each break an invariant (they are the mistakes these invariants
exist for), and the 1.3.1 behaviour (own-journal restore rows start unticked) must fail in Q3 and Q9 and
nowhere else. A sample of the sequences is written to tests/seq_corpus.json; tests/Sequences.Tests.ps1
replays it on the real engine with the in-memory provider and compares every step.

    python3 tests/seq_harness.py            run, exit 1 on any problem
    python3 tests/seq_harness.py --corpus   also write tests/seq_corpus.json
    python3 tests/seq_harness.py --depth 4  longer sequences (about 400,000; minutes instead of seconds)
"""
import copy
import itertools
import json
import pathlib
import random
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import combo_harness as ch  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
OS = {'build': 26100, 'ubr': 99999, 'family': 'Enterprise', 'domain': True, 'defender': True, 'winfw': True, 'mdm': False}
CHECKS = ['NET-LLMNR', 'CRED-WDIGEST', 'EXEC-AUTORUN', 'RA-RDP']
BY_ID = {c['id']: c for c in ch.CAT['checks']}
ABSENT = {'Exists': False, 'KeyExists': False, 'Type': None, 'Data': None}


def target_key(t):
    """Port of Get-PlTargetKey for registry targets."""
    return 'Registry|' + t['path'].upper() + '|' + t['name'].upper()


def set_targets(check):
    """Port of Get-PlCheckTargets: a policy value that decides instead of a local one (field local) is a target only
    while it is set, and no operation here sets one (tests/Combinations.Tests.ps1 covers it)."""
    return [t for t in ch.check_targets(check) if not t.get('local')]


TARGETS = {}
for _cid in CHECKS:
    for _t in set_targets(BY_ID[_cid]):
        assert _t['kind'] == 'Registry' and _t.get('type', 'DWord') == 'DWord' and not _t.get('readonly'), _cid
        TARGETS[target_key(_t)] = (_cid, _t)
KEYS = sorted(TARGETS)


def value_state(v):
    if v is None:
        return dict(ABSENT)
    return {'Exists': True, 'KeyExists': True, 'Type': 'DWord', 'Data': v}


def passes(t, s):
    return ch.target_pass(t, s, OS, ch.FNS) == 'Pass'


class Engine:
    """The change engine over an in-memory registry. variant selects a deliberately wrong port."""

    def __init__(self, variant=''):
        self.variant = variant
        self.store = {}
        self.journal = []
        self.batches = []
        self.line = 0

    def read(self, t):
        return copy.deepcopy(self.store.get(target_key(t), ABSENT))

    def write(self, t, desired):
        self.store[target_key(t)] = ch.readback(t, desired, OS)

    # ---- New-PlPlan
    def plan_checks(self, ids, mode):
        items, planned = [], set()
        action = {'Recommended': 'Harden', 'Default': 'Default', 'Off': 'Off'}[mode]
        for cid in dict.fromkeys(ids):
            chk = BY_ID[cid]
            if not ch.applies(chk, OS):
                continue
            for t in set_targets(chk):
                desired = ch.desired_state(t, mode, OS)
                if desired is None:
                    continue
                k = target_key(t)
                if k in planned:
                    continue
                planned.add(k)
                before = self.read(t)
                # New-PlPlan leaves a service that is not installed as it is: Palisade does not install services.
                if t['kind'] == 'Service' and before is not None and not bool(ch.f(before, 'Exists', True)):
                    continue
                if mode == 'Recommended':
                    if passes(t, before):
                        continue
                elif ch.state_equal(t, before, desired):
                    continue
                it = {'Key': k, 'Target': t, 'CheckId': cid, 'Action': action, 'Before': before, 'After': desired,
                      'Include': True, 'CanApply': True, 'Note': '', 'Class': 'PLAIN'}
                if mode != 'Recommended' and passes(t, before) and not passes(t, desired):
                    # Asked for by the user, so it stays ticked, and says that it lowers protection.
                    it.update(Note='LOWERS PROTECTION: ', Class='LOWERS')
                items.append(it)
        return items

    # ---- Invoke-PlPlan
    def apply(self, items, label, between=None):
        summary = {'Applied': 0, 'NoChange': 0, 'NotEffective': 0, 'Failed': 0, 'Skipped': 0, 'Total': 0}
        ticked = [i for i in items if i['Include']]
        summary['Total'] = len(ticked)
        todo = [i for i in ticked if i['CanApply']]
        summary['Skipped'] = len(ticked) - len(todo)
        if between:
            between()
        batch = len(self.batches)
        wrote = []
        for it in todo:
            t = it['Target']
            before = self.read(t)
            # The setting changed after the plan was made, and against what is there now the change would lower
            # protection without having been reviewed as such: not applied.
            if (self.variant != 'no-drift-guard' and not ch.state_equal(t, before, it['Before']) and it['Class'] not in ('LOWERS', 'LOWERS-OFF')
                    and it['Action'] in ('Restore', 'Replay', 'Default', 'Off') and passes(t, before) and not passes(t, it['After'])):
                summary['Skipped'] += 1
                it['Status'] = 'Skipped'
                continue
            if ch.state_equal(t, before, it['After']):
                summary['NoChange'] += 1
                if self.variant == 'journal-nochange':
                    wrote.append(self._entry(batch, it, before, before, 'NoChange'))
                continue
            self.write(t, it['After'])
            after = self.read(t)
            result = 'Applied' if ch.state_equal(t, after, it['After']) else 'NotEffective'
            summary[result] += 1
            recorded = it['Before'] if self.variant == 'plan-time-before' else before
            wrote.append(self._entry(batch, it, recorded, after, result))
            wrote[-1]['flagged'] = it['Class'] in ('LOWERS', 'LOWERS-OFF')
            wrote[-1]['planBefore'] = it['Before']
        if wrote:
            self.batches.append({'Index': batch, 'Label': label, 'Entries': wrote})
        return summary

    def _entry(self, batch, it, before, after, result):
        self.line += 1
        e = {'line': self.line, 'batch': batch, 'action': it['Action'], 'checkId': it['CheckId'], 'key': it['Key'], 'target': it['Target'],
             'before': ch.journal_roundtrip(before), 'after': ch.journal_roundtrip(it['After']), 'verified': ch.journal_roundtrip(after),
             'result': result, 'changed': not ch.state_equal(it['Target'], after, before), 'reversible': True}
        self.journal.append(e)
        return e

    # ---- New-PlPlanFromJournal
    def plan_journal(self, entries, mode, own=True):
        ordered = sorted(entries, key=lambda e: e['line'])
        by_key = {}
        for e in ordered:
            if mode == 'Restore':
                if self.variant == 'restore-latest':
                    by_key[e['key']] = e
                else:
                    # A failed attempt that changed nothing gives way to the first entry that did change the setting.
                    idle = lambda x: x['result'] == 'Failed' and not x['changed']  # noqa: E731
                    if e['key'] not in by_key or (idle(by_key[e['key']]) and not idle(e)):
                        by_key[e['key']] = e
            else:
                by_key[e['key']] = e
        items = []
        for k, e in by_key.items():
            t = e['target']
            desired = e['before'] if mode == 'Restore' else e['after']
            before = self.read(t)
            it = {'Key': k, 'Target': t, 'CheckId': e['checkId'], 'Action': mode, 'Before': before, 'After': desired,
                  'Include': True, 'CanApply': True, 'Note': '', 'Class': 'PLAIN'}
            skip = ''
            if mode == 'Restore' and not e['reversible']:
                skip = 'Original change is not reversible'
            elif mode == 'Restore' and e['result'] == 'Failed' and not e['changed']:
                skip = 'Original change failed; nothing to restore'
            elif ch.state_equal(t, before, desired):
                skip = 'Already in this state'
            if skip:
                it.update(CanApply=False, Include=False, Note=skip, Class='SKIP')
            elif not passes(t, desired) and (passes(t, before) or not own):
                # Get-PlWeakeningNote: a catalog setting that passes now and would not afterwards; from a change
                # file any setting that would not pass afterwards.
                if own and self.variant != 'own-unticked':
                    it.update(Note='LOWERS PROTECTION: ', Class='LOWERS')
                else:
                    it.update(Include=False, Note='LOWERS PROTECTION, not selected: ', Class='LOWERS-OFF')
            items.append(it)
        return items

    def entries_of(self, batch_indexes):
        return [e for b in self.batches if b['Index'] in batch_indexes for e in b['Entries']]

    def snapshot(self):
        return {k: (bool(s.get('Exists')), s.get('Data')) for k, s in ((k, self.store.get(k, ABSENT)) for k in KEYS)}


# ------------------------------------------------------------------ operations
DRIFT_VALUES = [None, 0, 1, 2, 255]


def operations():
    ops = []
    for cid in CHECKS:
        ops.append(('harden', (cid,)))
        ops.append(('default', (cid,)))
    ops.append(('harden', tuple(CHECKS)))
    ops.append(('default', tuple(CHECKS)))
    for back in (1, 2):
        ops.append(('restore', back))
        ops.append(('replay', back))
    ops.append(('restore-all', 0))
    for k in (KEYS[0], KEYS[-1]):
        for v in (None, 1):
            ops.append(('drift', (k, v)))
    # Somebody hardens a setting while a restore that looked harmless is waiting to be confirmed.
    ops.append(('restore-drift', (1, target_key(ch.check_targets(BY_ID[CHECKS[0]])[0]), ch.check_targets(BY_ID[CHECKS[0]])[0]['rec'])))
    # A setting changes between the review and the apply.
    t0 = ch.check_targets(BY_ID[CHECKS[0]])[0]
    ops.append(('harden-drift', (CHECKS[0], target_key(t0), 1)))
    # ... to the very value the plan wants: the apply then finds nothing to do and must not journal anything.
    ops.append(('harden-drift', (CHECKS[0], target_key(t0), t0['rec'])))
    return ops


def nth_batch(eng, back):
    return eng.batches[-back] if len(eng.batches) >= back else None


def run_op(eng, op, record=None):
    """Runs one operation; returns (summary, items) or (None, None) when it does not apply."""
    kind, arg = op
    if kind == 'drift':
        k, v = arg
        eng.store[k] = value_state(v)
        return {'Applied': 0, 'NoChange': 0, 'NotEffective': 0, 'Failed': 0, 'Skipped': 0, 'Total': 0}, []
    if kind in ('harden', 'default'):
        items = eng.plan_checks(list(arg), 'Recommended' if kind == 'harden' else 'Default')
        return eng.apply(items, kind), items
    if kind == 'harden-drift':
        cid, k, v = arg
        items = eng.plan_checks([cid], 'Recommended')
        return eng.apply(items, kind, between=lambda: eng.store.__setitem__(k, value_state(v))), items
    if kind == 'restore-drift':
        back, k, v = arg
        b = nth_batch(eng, back)
        if b is None:
            return None, None
        items = eng.plan_journal(b['Entries'], 'Restore')
        return eng.apply(items, kind, between=lambda: eng.store.__setitem__(k, value_state(v))), items
    if kind in ('restore', 'replay'):
        b = nth_batch(eng, arg)
        if b is None:
            return None, None
        items = eng.plan_journal(b['Entries'], 'Restore' if kind == 'restore' else 'Replay')
        return eng.apply(items, kind), items
    if kind == 'restore-all':
        if not eng.batches:
            return None, None
        items = eng.plan_journal(eng.journal, 'Restore')
        return eng.apply(items, kind), items
    raise ValueError(kind)


# ------------------------------------------------------------------ invariants
PROBLEMS = {}


def problem(q, seq, msg):
    PROBLEMS.setdefault(q, []).append((seq, msg))


def same(k, a, b):
    """Two states of one setting, compared the way the engine compares them (Test-PlStateEqual). A value that
    was created and removed again leaves its key behind; that is the same state as never having had it."""
    return ch.state_equal(TARGETS[k][1], a if a is not None else ABSENT, b if b is not None else ABSENT)


def same_store(keys, a, b):
    return all(same(k, a.get(k, ABSENT), b.get(k, ABSENT)) for k in keys)


def clone(eng):
    c = Engine(eng.variant)
    c.store = copy.deepcopy(eng.store)
    c.journal = list(eng.journal)
    c.batches = [dict(b, Entries=list(b['Entries'])) for b in eng.batches]
    c.line = eng.line
    return c


def check_step(eng, before_store, before_len, op, summary, items, seq):
    kind = op[0]
    wrote = eng.journal[before_len:]
    # Q2
    if len(wrote) != summary['Applied'] + summary['NotEffective'] + summary['Failed']:
        problem('Q2', seq, '%s: %d journal entries for %s' % (kind, len(wrote), summary))
    seen = dict(before_store)
    if kind in ('harden-drift', 'restore-drift'):
        seen[op[1][1]] = value_state(op[1][2])
    for e in wrote:
        t = e['target']
        if not ch.state_equal(t, e['before'], seen.get(e['key'], ABSENT)):
            problem('Q2', seq, '%s: entry for %s records before=%s, the state when applied was %s' % (kind, e['key'], e['before'], seen.get(e['key'], ABSENT)))
        if not ch.state_equal(t, e['verified'], eng.store.get(e['key'], ABSENT)):
            problem('Q2', seq, '%s: entry for %s does not hold the state read back' % (kind, e['key']))
    # Q11
    for e in wrote:
        if e['action'] in ('Restore', 'Replay') and passes(e['target'], e['before']) and not passes(e['target'], e['verified']) and not e.get('flagged'):
            problem('Q11', seq, '%s took %s from passing to failing in a row that carried no warning' % (kind, e['key']))
    # Q1
    if kind == 'harden':
        for cid in op[1]:
            for t in ch.check_targets(BY_ID[cid]):
                if not passes(t, eng.read(t)):
                    problem('Q1', seq, 'after hardening %s, %s does not pass' % (cid, target_key(t)))
    # Q9
    if kind in ('restore', 'replay', 'restore-all', 'restore-drift'):
        for it in items:
            if it['CanApply'] and not it['Include']:
                problem('Q9', seq, '%s of the own journal: %s can be applied but starts unticked (%s)' % (kind, it['Key'], it['Note']))
    # Q10
    if kind == 'replay' and summary is not None:
        b = nth_batch(eng, op[1] + (1 if wrote else 0))
        if b is not None:
            last = {}
            for e in b['Entries']:
                last[e['key']] = e
            for k, e in last.items():
                if not ch.state_equal(e['target'], eng.store.get(k, ABSENT), e['after']):
                    problem('Q10', seq, 'after a replay, %s is not the value the batch requested' % k)


def check_tail(eng, seq, had_drift, initial):
    """Invariants about what can be done after a sequence; each runs on a copy."""
    if not eng.batches:
        return
    last = eng.batches[-1]
    touched = {e['key']: e for e in reversed(last['Entries'])}  # earliest entry per key
    # Q3 + Q4
    c = clone(eng)
    s1, items1 = run_op(c, ('restore', 1))
    for k, e in touched.items():
        if not ch.state_equal(e['target'], c.store.get(k, ABSENT), e['before']):
            problem('Q3', seq, 'restoring the last batch leaves %s at %s, it was %s before that batch' % (k, c.store.get(k, ABSENT), e['before']))
    store_after = copy.deepcopy(c.store)
    back = 2 if (s1['Applied'] + s1['NotEffective']) else 1
    s2, _ = run_op(c, ('restore', back))
    if s2 is not None and (s2['Applied'] or not same_store(KEYS, c.store, store_after)):
        problem('Q4', seq, 'the same restore a second time applied %d change(s)' % s2['Applied'])
    # Q5
    c = clone(eng)
    store_before = copy.deepcopy(c.store)
    s, _ = run_op(c, ('replay', 1))
    # Only when the batch is still in force: a later drift on its keys makes a replay a real change.
    in_force = all(ch.state_equal(e['target'], eng.store.get(e['key'], ABSENT), e['after']) for e in {e['key']: e for e in last['Entries']}.values())
    if in_force and (s['Applied'] or not same_store(KEYS, c.store, store_before)):
        problem('Q5', seq, 'a replay right after the batch applied %d change(s)' % s['Applied'])
    # Q8
    c = clone(eng)
    state_with_batch = copy.deepcopy(c.store)
    s1, _ = run_op(c, ('restore', 1))
    if s1['Applied']:
        run_op(c, ('restore', 1))
        for k in touched:
            if not same(k, c.store.get(k), state_with_batch.get(k)):
                problem('Q8', seq, 'restoring a restore does not bring %s back' % k)
    # Q6 + Q7
    first = {}
    for e in eng.journal:
        first.setdefault(e['key'], e)
    lifo = clone(eng)
    for b in reversed(list(eng.batches)):
        items = lifo.plan_journal(b['Entries'], 'Restore')
        lifo.apply(items, 'undo')
    for k, e in first.items():
        if not ch.state_equal(e['target'], lifo.store.get(k, ABSENT), e['before']):
            problem('Q6', seq, 'undoing every batch leaves %s at %s, before the first batch it was %s' % (k, lifo.store.get(k, ABSENT), e['before']))
    once = clone(eng)
    run_op(once, ('restore-all', 0))
    if not same_store(list(first), once.store, lifo.store):
        problem('Q7', seq, 'restoring all batches at once differs from undoing them one by one')
    if not had_drift:
        for k in first:
            if not same(k, once.store.get(k), initial.get(k)):
                problem('Q6', seq, 'without outside changes, restoring everything must end at the start state (%s)' % k)


def explore(variant, depth, starts, limit=None):
    PROBLEMS.clear()
    ops = operations()
    n = 0
    for start_name, start in starts:
        seqs = list(itertools.product(range(len(ops)), repeat=depth))
        if limit:
            # A sample for the wrong ports: shuffled, so it is not just the sequences that start with the first operation.
            random.Random(7).shuffle(seqs)
        for seq in seqs:
            eng = Engine(variant)
            eng.store = copy.deepcopy(start)
            ran, drift = [], False
            ok = True
            for i in seq:
                op = ops[i]
                before_store = copy.deepcopy(eng.store)
                before_len = len(eng.journal)
                summary, items = run_op(eng, op)
                if summary is None:
                    ok = False
                    break
                ran.append(op)
                drift = drift or op[0] in ('drift', 'harden-drift', 'restore-drift')
                check_step(eng, before_store, before_len, op, summary, items, (start_name, tuple(ran)))
            if not ok:
                continue
            n += 1
            check_tail(eng, (start_name, tuple(ran)), drift, start)
            if limit and n >= limit:
                return n
    return n


def weak_start():
    """Every setting at a value that fails its check."""
    s = {}
    for k, (cid, t) in TARGETS.items():
        rec = t.get('rec')
        s[k] = value_state(1 if ch.to_number(rec) == 0 else 0)
    return s


# ------------------------------------------------------------------ change file view (Q9, second half)
def check_change_file(variant=''):
    eng = Engine(variant)
    eng.store = weak_start()
    run_op(eng, ('harden', tuple(CHECKS)))
    own = eng.plan_journal(eng.journal, 'Restore', own=True)
    other = eng.plan_journal(eng.journal, 'Restore', own=False)
    bad = []
    if not all(i['Include'] and i['Class'] == 'LOWERS' for i in own):
        bad.append('own journal: every restore row must be ticked and carry the warning')
    if not all((not i['Include']) and i['Class'] == 'LOWERS-OFF' for i in other):
        bad.append('change file: every restore row lowers protection and must start unticked')
    return bad


# ------------------------------------------------------------------ corpus for Pester
def make_corpus(count, seed):
    rnd = random.Random(seed)
    ops = operations()
    fixed = [
        [('harden', tuple(CHECKS)), ('restore', 1), ('restore', 1)],
        [('harden', ('NET-LLMNR',)), ('default', ('NET-LLMNR',)), ('restore-all', 0)],
        [('drift', (KEYS[0], 1)), ('harden', tuple(CHECKS)), ('default', tuple(CHECKS)), ('restore', 2), ('replay', 1)],
        [('harden', tuple(CHECKS)), ('restore', 1), ('replay', 2), ('restore', 1), ('restore', 1)],
        [('harden-drift', operations()[-2][1]), ('restore', 1)],
        [('harden', ('NET-LLMNR',)), ('default', ('NET-LLMNR',)), ('restore-drift', operations()[-3][1]), ('restore', 1)],
        [('harden-drift', operations()[-1][1]), ('harden', tuple(CHECKS)), ('restore-all', 0)],
    ]
    seqs = list(fixed)
    while len(seqs) < count:
        seqs.append([ops[rnd.randrange(len(ops))] for _ in range(rnd.randint(3, 7))])
    cases = []
    for si, seq in enumerate(seqs):
        for start_name, start in (('stock', {}), ('weak', weak_start())):
            eng = Engine()
            eng.store = copy.deepcopy(start)
            steps = []
            for op in seq:
                summary, items = run_op(eng, op)
                if summary is None:
                    continue
                kind, arg = op
                step = {'op': kind}
                if kind in ('harden', 'default'):
                    step['ids'] = list(arg)
                elif kind in ('restore', 'replay'):
                    step['back'] = arg
                elif kind == 'drift':
                    step['key'] = arg[0]
                    step['value'] = arg[1]
                elif kind == 'harden-drift':
                    step['ids'] = [arg[0]]
                    step['key'] = arg[1]
                    step['value'] = arg[2]
                elif kind == 'restore-drift':
                    step['back'] = arg[0]
                    step['key'] = arg[1]
                    step['value'] = arg[2]
                step['counts'] = {k: summary[k] for k in ('Applied', 'NoChange', 'NotEffective', 'Failed', 'Skipped')}
                step['rows'] = [{'key': i['Key'], 'include': bool(i['Include']), 'cls': i['Class']} for i in items]
                step['state'] = {k: (None if not ex else data) for k, (ex, data) in eng.snapshot().items()}
                step['entries'] = len(eng.journal)
                steps.append(step)
            if steps:
                cases.append({'name': 'seq %d from %s' % (si, start_name), 'start': {k: (None if not s.get('Exists') else s.get('Data')) for k, s in start.items()}, 'steps': steps})
    return cases


def main():
    t0 = time.time()
    depth = 3
    if '--depth' in sys.argv:
        depth = int(sys.argv[sys.argv.index('--depth') + 1])
    starts = [('stock', {}), ('weak', weak_start())]
    n = explore('', depth, starts)
    problems = sum(len(v) for v in PROBLEMS.values())
    for q in sorted(PROBLEMS):
        for seq, msg in PROBLEMS[q][:3]:
            print('PROBLEM %s %s: %s' % (q, seq, msg))
    for msg in check_change_file():
        problems += 1
        print('PROBLEM Q9 ' + msg)
    # Deliberately wrong ports: each must be caught, and by the invariant written for it.
    expected = {'restore-latest': {'Q6', 'Q7'}, 'plan-time-before': {'Q2', 'Q3'}, 'journal-nochange': {'Q2'}, 'no-drift-guard': {'Q11'}}
    killed = 0
    for variant, want in expected.items():
        explore(variant, depth, starts, limit=1500)
        got = set(PROBLEMS)
        if got & want:
            killed += 1
        else:
            problems += 1
            print('PROBLEM wrong port %s was not caught by %s (broke %s)' % (variant, sorted(want), sorted(got) or 'nothing'))
    # The 1.3.1 behaviour: rows that lower protection start unticked in the own journal too.
    explore('own-unticked', depth, starts, limit=1500)
    legacy = set(PROBLEMS)
    legacy_file = check_change_file('own-unticked')
    # Q3 and Q9 are the defect itself; a restore that does nothing also breaks what builds on it (Q6 to Q8),
    # and a replay of a batch that lowered protection is left unticked the same way (Q10).
    if not ({'Q3', 'Q9'} <= legacy) or not legacy <= {'Q3', 'Q6', 'Q7', 'Q8', 'Q9', 'Q10'}:
        problems += 1
        print('PROBLEM the 1.3.1 restore default should fail Q3 and Q9 (and only what follows from them); it failed %s' % sorted(legacy))
    if not legacy_file:
        problems += 1
        print('PROBLEM the 1.3.1 restore default was not caught by the own-journal row check')
    PROBLEMS.clear()
    if '--corpus' in sys.argv:
        cases = make_corpus(30, 1302)
        out = ROOT / 'tests' / 'seq_corpus.json'
        doc = {'about': 'Operation sequences with the state, results and review rows expected after every step. Written by tests/seq_harness.py; replayed by tests/Sequences.Tests.ps1.',
               'checks': CHECKS, 'keys': KEYS, 'cases': cases}
        out.write_bytes((json.dumps(doc, indent=1, ensure_ascii=True) + '\n').encode('ascii'))
        print('seq corpus: %d cases, %d steps -> %s (%d bytes)' % (len(cases), sum(len(c['steps']) for c in cases), out.name, out.stat().st_size))
    print('seq harness: %d sequences of %d operations (%d kinds) from 2 start states, 11 invariants; %d of %d wrong ports caught; 1.3.1 restore default fails in %s' % (
        n, depth, len(operations()), killed, len(expected), ', '.join(sorted(legacy & {'Q3', 'Q9'})) or 'nothing'))
    print('%d problem(s) in %.1fs' % (problems, time.time() - t0))
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()
