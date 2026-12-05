"""
Python mirror of Palisade's heuristic engine, run against tests/corpus.json.
Validates the *rules data* (regexes, ordering, weights) that Palisade.ps1 executes.
The PowerShell implementation is tested against the same corpus by tests/Palisade.Tests.ps1.
Usage: python3 tests/test_rules.py [path-to-rules.json]
"""
import json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# A rules file can be named only when this file is the program: imported, the arguments belong to the importer.
rules = json.loads((pathlib.Path(sys.argv[1]) if (__name__ == '__main__' and len(sys.argv) > 1) else ROOT / 'gen' / 'rules.json').read_text())
corpus = json.loads((ROOT / 'tests' / 'corpus.json').read_text())

def normalize(cmd):
    t = cmd
    for d in ('–', '—', '―'):
        t = t.replace(d, '-')
    t = t.replace('^', '').replace('""', '')
    return re.sub(r'\s+', ' ', t).strip()

def arg_hits(cmd):
    norm = normalize(cmd)
    hits = []
    for r in rules['argRules']:
        if r.get('ctx') and not re.search(r['ctx'], norm):
            continue
        if re.search(r['re'], norm):
            hits.append(r['id'])
    for c in rules['countRules']:
        if cmd.count(c['char']) >= c['min']:
            hits.append(c['id'])
    return hits

def path_class(path):
    for r in rules['pathRules']:
        if re.search(r['re'], path):
            return r['cls']
    return 'Other'

def rmm_match(text):
    for r in rules['rmm']:
        if re.search(r['re'], text):
            return r['name']
    return None

def policy_weak(key, name, value):
    for p in rules['policyWeak']:
        if not re.search(p['keyRe'], key):
            continue
        if p['name'] != '*' and p['name'].lower() != name.lower():
            continue
        if p.get('nameRe') and not re.search(p['nameRe'], name):
            continue
        if p['bad'] == 'any' or value in p['bad']:
            return True
    return False

def inv_allowed(path, name):
    return any(re.search(a['pathRe'], path) and re.search(a['nameRe'], name) for a in rules['invAllow'])

def main():
    state = {'fails': 0, 'total': 0}

    def report(ok, msg):
        state['total'] += 1
        if not ok:
            state['fails'] += 1
            print('FAIL', msg)


    pos = neg = 0
    for case in corpus['commands']:
        hits = sorted(arg_hits(case['cmd']))
        exp = sorted(case['expect'])
        report(hits == exp, '%-50s expected %s got %s' % (case['label'], exp, hits))
        if exp: pos += 1
        else: neg += 1
    variants = 0
    for case in corpus.get('variants', []):
        hits = sorted(set(arg_hits(case['cmd'])))
        exp = sorted(case['expect'])
        ok = (hits == exp) if case['mode'] == 'exact' else set(exp) <= set(hits)
        report(ok, '%-50s expected %s %s got %s' % (case['label'], case['mode'], exp, hits))
        variants += 1
    for case in corpus['paths']:
        got = path_class(case['path'])
        report(got == case['cls'], 'path %s expected %s got %s' % (case['path'], case['cls'], got))
    for case in corpus['rmm']:
        got = rmm_match(case['text'])
        report(got == case['expect'], 'rmm %r expected %s got %s' % (case['text'], case['expect'], got))
    for case in corpus['policies']:
        got = policy_weak(case['key'], case['name'], case['value'])
        report(got == case['expect'], 'policy %s\\%s=%r expected %s got %s' % (case['key'], case['name'], case['value'], case['expect'], got))
    for case in corpus['invAllow']:
        got = inv_allowed(case['path'], case['name'])
        report(got == case['expect'], 'invAllow %s [%s] expected %s got %s' % (case['path'], case['name'], case['expect'], got))

    # Coverage: every arg rule should be exercised by at least one positive case
    fired = {h for c in corpus['commands'] for h in c['expect']}
    for r in rules['argRules'] + rules['countRules']:
        report(r['id'] in fired, 'rule %s has no positive corpus case' % r['id'])

    total, fails = state['total'], state['fails']
    print('%d/%d assertions passed (%d positive, %d negative command cases, %d obfuscated variants, %d paths, %d rmm, %d policy, %d allowlist)' % (
        total - fails, total, pos, neg, variants, len(corpus['paths']), len(corpus['rmm']), len(corpus['policies']), len(corpus['invAllow'])))
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
