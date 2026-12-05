"""Measure how much of a hardening benchmark Palisade reads.

Input: one or more finding lists in the HardeningKitty CSV format (CIS, DISA STIG, Microsoft baseline,
or your own). Nothing from the lists is copied into Palisade; the script only counts matches, so it can
be run against licensed content such as your organisation's CIS lists.

A row counts as covered when Palisade reads the same setting: same registry path and value name, audit
subcategory GUID, security policy key, user right, service, ASR rule GUID or built-in account. The
recommended value may differ. Checks that assess a setting through an evaluator instead of a target are
only counted for user rights, so the result is a lower bound.

    python3 tools/measure_coverage.py [--missing] list1.csv [list2.csv ...]
"""
import argparse
import collections
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ACCOUNT_POLICY = {'length of password history maintained': 'PASSWORDHISTORYSIZE', 'minimum password length': 'MINIMUMPASSWORDLENGTH',
                  'maximum password age': 'MAXIMUMPASSWORDAGE', 'minimum password age': 'MINIMUMPASSWORDAGE',
                  'account lockout threshold': 'LOCKOUTBADCOUNT', 'account lockout duration': 'LOCKOUTDURATION',
                  'reset account lockout counter': 'RESETLOCKOUTCOUNT'}


def palisade_keys(catalog, rules):
    keys = {}
    for c in catalog['checks']:
        for t in c.get('targets') or []:
            k = t['kind']
            if k == 'Registry': key = 'Registry|%s|%s' % (t['path'].upper(), t['name'].upper())
            elif k == 'Audit': key = 'Audit|' + t['guid'].upper()
            elif k == 'SecPol': key = 'SecPol|' + t['key'].upper()
            elif k == 'Service': key = 'Service|' + t['name'].upper()
            elif k == 'MpAsr': key = 'MpAsr|' + t['id'].upper()
            elif k == 'MpPref': key = 'MpPref|' + t['name'].upper()
            elif k == 'LocalUser': key = 'LocalUser|%s' % t['rid']
            else: continue
            keys.setdefault(key, (c['id'], t))
        data = c.get('data') or {}
        if c.get('eval') == 'Test-PlUserRightBaseline' and data.get('priv'):
            keys.setdefault('UserRight|' + data['priv'].upper(), (c['id'], None))
    for priv in rules.get('privExpected', {}):
        keys.setdefault('UserRight|' + priv.upper(), ('CRED-URA', None))
    keys.setdefault('UserRight|SEDENYNETWORKLOGONRIGHT', ('CRED-DENYNET', None))
    return keys


def row_key(r):
    m, arg, name = r['Method'], (r['MethodArgument'] or '').strip(), r['Name']
    if m == 'Registry':
        path = r['RegistryPath'].replace('HKLM:\\', 'HKLM\\').replace('HKCU:\\', 'HKCU\\').rstrip('\\')
        return 'Registry|%s|%s' % (path.upper(), r['RegistryItem'].upper())
    if m == 'auditpol': return 'Audit|' + arg.upper()
    if m == 'accountpolicy': return 'SecPol|' + ACCOUNT_POLICY.get(name.strip().lower(), name.upper())
    if m == 'secedit': return 'SecPol|' + arg.split('\\')[-1].upper()
    if m == 'accesschk': return 'UserRight|' + arg.upper()
    if m == 'service': return 'Service|' + arg.upper()
    if m == 'MpPreferenceAsr': return 'MpAsr|' + arg.upper()
    if m == 'MpPreference': return 'MpPref|' + arg.upper()
    if m == 'localaccount':
        return ('LocalUser|' if 'status' in name.lower() else 'LocalUserName|') + arg
    return '%s|%s|%s' % (m, r['RegistryPath'].upper(), arg.upper())


def as_int(v):
    v = (v or '').strip()
    return int(v) if v.lstrip('-').isdigit() else None


def agrees(rec, t):
    """True/False when a machine set to the list's recommended value would pass Palisade's target; None if unknown."""
    v, cmp = as_int(rec), t.get('cmp', 'eq')
    if v is None or not isinstance(t.get('rec'), int) or isinstance(t.get('rec'), bool): return None
    if cmp == 'eq': return v == t['rec']
    if cmp == 'in': return v in (t.get('ok') or [])
    if cmp == 'ge': return v >= t['rec']
    if cmp == 'le': return v <= t['rec']
    if cmp == 'range': return t['ok'][0] <= v <= t['ok'][1]
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('lists', nargs='+', type=pathlib.Path)
    ap.add_argument('--missing', action='store_true', help='list the rows Palisade does not read')
    ap.add_argument('--catalog', type=pathlib.Path, default=ROOT / 'gen' / 'catalog.json')
    ap.add_argument('--rules', type=pathlib.Path, default=ROOT / 'gen' / 'rules.json')
    a = ap.parse_args()
    keys = palisade_keys(json.loads(a.catalog.read_text(encoding='utf-8')), json.loads(a.rules.read_text(encoding='utf-8')))
    for path in a.lists:
        rows = list(csv.DictReader(path.open(encoding='utf-8-sig', newline='')))
        total, covered = collections.Counter(), collections.Counter()
        agree = collections.Counter()
        missing = []
        for r in rows:
            total[r['Method']] += 1
            hit = keys.get(row_key(r))
            if hit:
                covered[r['Method']] += 1
                if hit[1] is not None and r['Method'] == 'Registry':
                    agree[agrees(r['RecommendedValue'], hit[1])] += 1
            else:
                missing.append(r)
        n, c = sum(total.values()), sum(covered.values())
        print('%s: %d of %d rows read by Palisade (%.0f%%)' % (path.name, c, n, 100.0 * c / n if n else 0))
        for m in sorted(total, key=lambda x: -total[x]):
            print('  %-30s %4d of %4d' % (m, covered[m], total[m]))
        if agree:
            print('  registry rows covered with a comparable value: %d agree with Palisade, %d differ, %d not comparable'
                  % (agree[True], agree[False], agree[None]))
        if a.missing:
            for r in missing:
                print('    not read: %-22s %-28s %s' % (r['ID'], r['Method'], r['Name'][:90]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
