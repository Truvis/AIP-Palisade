#!/usr/bin/env python3
"""
Validate the shipped profiles (profiles/*.json, format palisade.profile/1) against gen/catalog.json and
write gen/profiles.json, which build.py embeds into Palisade.ps1.

The rules mirror Test-PlProfileData and Resolve-PlProfileChecks in src/55_profiles.ps1, so a profile that
passes here also loads in Palisade, and the counts printed here are the counts the GUI shows.

  python3 tools/profiles_src.py            validate, resolve and write gen/profiles.json
  python3 tools/profiles_src.py --list     also print every resolved check per profile
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORMAT = 'palisade.profile/1'
TAGS = ('Essential', 'Strict', 'Baseline')
MODES = ('Recommended', 'Default', 'Off')
FIELDS = ('format', 'name', 'description', 'caution', 'basedOn', 'checks', 'exclude')
# Display order of the shipped profiles; any other file follows in name order.
ORDER = ('essential', 'strict', 'baseline', 'home', 'gaming', 'developer', 'small-office', 'travel', 'high-security')


def changeable(c):
    if c.get('targetsFn'):
        return True
    return any(not t.get('readonly') for t in c.get('targets', []))


def supports(c, mode):
    """Mirror of Test-PlCheckSupportsMode (Get-PlDesiredState without the operating system)."""
    if not changeable(c):
        return False
    if c.get('targetsFn'):
        return mode != 'Off'
    for t in c.get('targets', []):
        if t.get('readonly'):
            continue
        if mode == 'Recommended':
            return True
        if mode == 'Off' and 'off' in t:
            return True
        if mode == 'Default' and not t.get('noDefault') and (
                t['kind'] in ('Registry', 'MpAsr') or t.get('def') is not None or t.get('defRules')):
            return True
    return False


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def validate(data, index):
    errs = []
    if not isinstance(data, dict):
        return ['The profile is not a JSON object.']
    for k in data:
        if k not in FIELDS:
            errs.append("Unknown field '%s'." % k)
    if data.get('format') != FORMAT:
        errs.append("format must be '%s'." % FORMAT)
    name = data.get('name')
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        errs.append('name must be text of 1 to 60 characters.')
    for f in ('description', 'caution'):
        v = data.get(f)
        if v is not None and (not isinstance(v, str) or len(v) > 600):
            errs.append('%s must be text of at most 600 characters.' % f)
    if not data.get('description'):
        errs.append('description is required.')
    for f in ('name', 'description', 'caution'):
        v = data.get(f)
        if isinstance(v, str):
            if '—' in v or '–' in v:
                errs.append('%s: no em or en dashes (house style).' % f)
            try:
                v.encode('ascii')
            except UnicodeEncodeError:
                errs.append('%s: shipped profiles are ASCII.' % f)
    tags = as_list(data.get('basedOn'))
    for tg in tags:
        if tg not in TAGS:
            errs.append("basedOn: '%s' is not one of %s." % (tg, ', '.join(TAGS)))
    seen = set()
    entries = as_list(data.get('checks'))
    for e in entries:
        cid, mode = None, 'Recommended'
        if isinstance(e, str):
            cid = e
        elif isinstance(e, dict):
            for k in e:
                if k not in ('id', 'mode'):
                    errs.append("checks: unknown field '%s'." % k)
            cid = e.get('id')
            if e.get('mode') is not None:
                mode = e['mode']
        if not isinstance(cid, str) or not cid:
            errs.append('checks: every entry needs a check id.')
            continue
        if not isinstance(mode, str) or mode not in MODES:
            errs.append("%s: mode '%s' is not one of %s." % (cid, mode, ', '.join(MODES)))
            continue
        c = index.get(cid.upper())
        if c is None:
            errs.append('%s: no such check in this version of Palisade.' % cid)
            continue
        if c['id'] in seen:
            errs.append('%s: listed more than once.' % cid)
            continue
        seen.add(c['id'])
        if not changeable(c):
            errs.append('%s: read-only check, nothing to apply.' % cid)
        elif not supports(c, mode):
            errs.append('%s: has no %s state.' % (cid, mode))
    xseen = set()
    for x in as_list(data.get('exclude')):
        if not isinstance(x, str):
            errs.append('exclude: entries must be check ids.')
            continue
        c = index.get(x.upper())
        if c is None:
            errs.append('exclude: %s: no such check in this version of Palisade.' % x)
            continue
        if c['id'] in xseen:
            errs.append('exclude: %s: listed more than once.' % x)
            continue
        xseen.add(c['id'])
        if c['id'] in seen:
            errs.append('%s: both in checks and in exclude.' % x)
    if not errs and not tags and not entries:
        errs.append('The profile selects nothing: give basedOn or checks.')
    return errs


def resolve(data, catalog, index):
    """Mirror of Resolve-PlProfileChecks: [(id, mode)] in catalog order."""
    tags = as_list(data.get('basedOn'))
    sel = {}
    for c in catalog['checks']:
        if any(tg in c.get('profiles', []) for tg in tags):
            sel[c['id']] = 'Recommended'
    for e in as_list(data.get('checks')):
        cid, mode = (e, 'Recommended') if isinstance(e, str) else (e['id'], e.get('mode') or 'Recommended')
        sel[index[cid.upper()]['id']] = mode
    for x in as_list(data.get('exclude')):
        sel.pop(index[x.upper()]['id'], None)
    return [(c['id'], sel[c['id']]) for c in catalog['checks'] if c['id'] in sel]


def main():
    catalog = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))
    index = {c['id'].upper(): c for c in catalog['checks']}
    files = sorted((ROOT / 'profiles').glob('*.json'),
                   key=lambda p: (ORDER.index(p.stem) if p.stem in ORDER else len(ORDER), p.stem))
    out, failed = [], False
    for p in files:
        raw = p.read_bytes()
        try:
            data = json.loads(raw.decode('ascii'))
        except (UnicodeDecodeError, ValueError) as e:
            print('PROFILE %s: not valid ASCII JSON: %s' % (p.name, e))
            failed = True
            continue
        errs = validate(data, index)
        if errs:
            failed = True
            for e in errs:
                print('PROFILE %s: %s' % (p.name, e))
            continue
        res = resolve(data, catalog, index)
        changeable_n = sum(1 for cid, _ in res if changeable(index[cid.upper()]))
        print('profile %-14s %-28s %3d checks (%d changeable)' % (p.stem, data['name'], len(res), changeable_n))
        if '--list' in sys.argv:
            for cid, mode in res:
                print('    %-24s %s' % (cid, mode))
        out.append({'id': p.stem, 'profile': data})
    if failed:
        sys.exit('profiles: validation failed')
    if [o['id'] for o in out][:len(ORDER)] != list(ORDER):
        sys.exit('profiles: the shipped profiles %s must all exist' % ', '.join(ORDER))
    text = '[\n' + ',\n'.join(json.dumps(o, separators=(',', ':'), ensure_ascii=True) for o in out) + '\n]'
    (ROOT / 'gen' / 'profiles.json').write_text(text, encoding='ascii')
    print('wrote gen/profiles.json: %d profiles' % len(out))


if __name__ == '__main__':
    main()
