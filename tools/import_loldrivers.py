#!/usr/bin/env python3
"""
Turns the LOLDrivers list (https://www.loldrivers.io/api/drivers.csv, project https://github.com/magicsword-io/LOLDrivers,
Apache License 2.0) into tools/loldrivers.json, the part of it Palisade ships: for each driver of the list its file
name, whether it is listed as vulnerable or as malicious, and the first 8 bytes of every SHA-256 and Authenticode
SHA-256 (authentihash) of its known samples. tools/rules_src.py packs that into the rules JSON of the script, and
Get-PlInvVulnDrivers (src/61_hiding.ps1) looks up the drivers of this PC in it.

Eight bytes of a SHA-256 tell 2^64 files apart: the chance that one of the few hundred drivers of a PC matches one of
the 4,000-odd prefixes by accident is about 10^-14. The download is data: it is read as CSV and nothing in it is run.

    python3 tools/import_loldrivers.py <drivers.csv> [--last-modified "<Last-Modified header>"]
"""
import csv
import datetime
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / 'tools' / 'loldrivers.json'
HEX64 = re.compile(r'^[0-9a-f]{64}$')
NAME = re.compile(r'^[A-Za-z0-9_.\-]{1,64}$')


def hashes(cell):
    out = []
    for h in re.split(r'[,\s;]+', cell or ''):
        h = h.strip().lower()
        if HEX64.match(h):
            out.append(h[:16])
    return sorted(set(out))


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    src = pathlib.Path(argv[1])
    raw = src.read_bytes()
    modified = ''
    if '--last-modified' in argv:
        modified = argv[argv.index('--last-modified') + 1]
    csv.field_size_limit(10 ** 8)
    rows = list(csv.DictReader(raw.decode('utf-8').splitlines(), strict=True))
    need = ('Id', 'Category', 'Tags', 'Verified', 'KnownVulnerableSamples_SHA256', 'KnownVulnerableSamples_Authentihash_SHA256')
    for k in need:
        if rows and k not in rows[0]:
            sys.exit('drivers.csv has no column %s' % k)
    entries = []
    for r in rows:
        cat = (r['Category'] or '').strip().lower()
        if cat not in ('vulnerable driver', 'malicious'):
            sys.exit('unknown category %r in %s' % (cat, r['Id']))
        name = (r['Tags'] or '').split(',')[0].strip()
        if not NAME.match(name):
            name = 'driver'
        h = hashes(r['KnownVulnerableSamples_SHA256'])
        a = hashes(r['KnownVulnerableSamples_Authentihash_SHA256'])
        if not h and not a:
            continue
        entries.append({'id': (r['Id'] or '').strip().lower(), 'name': name, 'cat': 'm' if cat == 'malicious' else 'v',
                        'verified': (r['Verified'] or '').strip().lower() == 'true', 'h': h, 'a': a})
    entries.sort(key=lambda e: (e['name'].lower(), e['id']))
    doc = {
        'source': 'https://www.loldrivers.io/api/drivers.csv',
        'project': 'https://github.com/magicsword-io/LOLDrivers',
        'license': 'Apache-2.0',
        'retrieved': datetime.date.today().isoformat(),
        'lastModified': modified,
        'csvSha256': hashlib.sha256(raw).hexdigest(),
        'drivers': len(entries),
        'malicious': sum(1 for e in entries if e['cat'] == 'm'),
        'prefixes': len({p for e in entries for p in e['h'] + e['a']}),
        'entries': entries,
    }
    OUT.write_text(json.dumps(doc, indent=0, ensure_ascii=True) + '\n', encoding='ascii', newline='\n')
    print('wrote %s: %d drivers (%d malicious), %d hash prefixes, csv sha256 %s' % (OUT.relative_to(ROOT), doc['drivers'], doc['malicious'], doc['prefixes'], doc['csvSha256']))


if __name__ == '__main__':
    main(sys.argv)
