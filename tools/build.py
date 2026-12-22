#!/usr/bin/env python3
"""
Assemble Palisade from src/*.ps1, the generated catalog/rules/profiles JSON and the logo (tools/logo_src.py), as two builds of the same code:

  dist/Palisade.Source.ps1  the commented build: every function documented, every comment kept
  dist/Palisade.ps1         the production build: comments and blank lines removed, nothing encoded

  python3 tools/build.py            # regenerate gen/*.json, build both, prove them equivalent, lint both
  python3 tools/build.py --no-lint  # build only (the equivalence proof still runs)

Each output is a single ASCII-only, CRLF, BOM-less script so it runs unchanged in Windows
PowerShell 5.1 (which reads BOM-less files as the ANSI code page) and PowerShell 7.
"""
import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / 'src'
GEN = ROOT / 'gen'
DIST = ROOT / 'dist'


def run(script):
    subprocess.run([sys.executable, str(ROOT / 'tools' / script)], check=True)


def embed_catalog(obj):
    """One check per line: compact but still diffable."""
    head = {k: v for k, v in obj.items() if k != 'checks'}
    lines = [json.dumps(c, separators=(',', ':'), ensure_ascii=True) for c in obj['checks']]
    h = json.dumps(head, separators=(',', ':'), ensure_ascii=True)
    return h[:-1] + ',"checks":[\n' + ',\n'.join(lines) + '\n]}'


def stale_names(text, defined):
    """Verb-PlNoun names in a PowerShell test file (comments left out) that are functions neither of the
    script (defined: lower-case names) nor of the file itself."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import compact
    code = compact.strip(text.replace('\r\n', '\n'))
    local = set(m.group(1).lower() for m in re.finditer(r'(?im)^\s*function\s+(?:script:|global:)?([A-Za-z]+-[A-Za-z0-9]+)', code))
    used = set(re.findall(r'(?<![\w$.-])([A-Z][A-Za-z]+-Pl[A-Z][A-Za-z0-9]+)\b', code))
    return sorted(n for n in used if n.lower() not in defined and n.lower() not in local)


BOUNDARY_RE = re.compile(r'(?m)^if \(\$EngineOnly\) \{ return \}[ ]*$')


def late_names(text, script):
    """Functions a test file uses that the script defines only after its engine boundary. Every suite loads the
    script with -EngineOnly, which returns at that line, so such a function does not exist when the test runs:
    the call (or the Mock of it) fails with CommandNotFound and tests nothing."""
    marks = BOUNDARY_RE.findall(script)
    if len(marks) != 1:
        sys.exit('the script must have exactly one engine boundary line, found %d' % len(marks))
    cut = BOUNDARY_RE.search(script).start()
    fn = re.compile(r'(?im)^\s*function\s+([A-Za-z]+-[A-Za-z0-9]+)')
    early = set(m.group(1).lower() for m in fn.finditer(script[:cut]))
    late = set(m.group(1).lower() for m in fn.finditer(script[cut:])) - early
    sys.path.insert(0, str(ROOT / 'tools'))
    import compact
    code = compact.strip(text.replace('\r\n', '\n'))
    local = set(m.group(1).lower() for m in re.finditer(r'(?im)^\s*function\s+(?:script:|global:)?([A-Za-z]+-[A-Za-z0-9]+)', code))
    used = set(re.findall(r'(?<![\w$.-])([A-Z][A-Za-z]+-Pl[A-Z][A-Za-z0-9]+)\b', code))
    return sorted(n for n in used if n.lower() in late and n.lower() not in local)


def run_tools(commands):
    """Runs Python scripts at the same time, at most one per processor and four in all, prints what each says in
    the order given, and ends the build when one of them fails. A script that is not there is left out."""
    commands = [c for c in commands if c[0].exists()]

    def run(command):
        return subprocess.run([sys.executable] + [str(x) for x in command], capture_output=True, text=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(run, commands))
    failed = []
    for command, r in zip(commands, results):
        print(r.stdout.strip())
        if r.returncode != 0:
            print(r.stderr.strip())
            failed.append(command[0].name)
    if failed:
        sys.exit(', '.join(failed) + ' failed')


def main():
    lint = '--no-lint' not in sys.argv
    run('catalog_src.py')
    run('rules_src.py')
    run('profiles_src.py')
    run('logo_src.py')
    logo = json.loads((GEN / 'logo.json').read_text(encoding='ascii'))
    catalog = json.loads((GEN / 'catalog.json').read_text(encoding='ascii'))
    rules = json.loads((GEN / 'rules.json').read_text(encoding='ascii'))
    profiles_text = (GEN / 'profiles.json').read_text(encoding='ascii')
    json.loads(profiles_text)
    cat_text = embed_catalog(catalog)
    rules_text = json.dumps(rules, indent=1, ensure_ascii=True)
    for name, t in (('catalog', cat_text), ('rules', rules_text), ('profiles', profiles_text)):
        for i, line in enumerate(t.splitlines(), 1):
            if line.startswith("'@"):
                sys.exit("%s JSON line %d would terminate the here-string" % (name, i))

    parts = sorted(SRC.glob('*.ps1'))
    chunks = []
    for p in parts:
        raw = p.read_bytes()
        if raw.startswith(b'\xef\xbb\xbf'):
            sys.exit('%s has a BOM' % p.name)
        try:
            text = raw.decode('ascii')
        except UnicodeDecodeError as e:
            line = raw[:e.start].count(b'\n') + 1
            sys.exit('%s line %d: non-ASCII byte (Windows PowerShell 5.1 would misread it)' % (p.name, line))
        chunks.append(text.replace('\r\n', '\n').rstrip('\n') + '\n')
    script = '\n'.join(chunks)
    if script.count('__CATALOG_JSON__') != 1 or script.count('__RULES_JSON__') != 1 or script.count('__PROFILES_JSON__') != 1:
        sys.exit('placeholder count mismatch')
    if script.count('__LOGO_PATH__') != 1 or script.count('__LOGO_ICO__') != 1:
        sys.exit('logo placeholder count mismatch')
    if not re.fullmatch(r'F1 M[0-9.,L ]+ Z', logo['path']) or not re.fullmatch(r'[A-Za-z0-9+/=]+', logo['ico']):
        sys.exit('gen/logo.json: the outline or the icon has characters that do not belong in a single-quoted string')
    script = script.replace('__LOGO_PATH__', logo['path']).replace('__LOGO_ICO__', logo['ico'])
    script = script.replace('__CATALOG_JSON__', cat_text).replace('__RULES_JSON__', rules_text).replace('__PROFILES_JSON__', profiles_text)
    if '\t' in script:
        n = script[:script.index('\t')].count('\n') + 1
        sys.exit('tab character at line %d' % n)
    script.encode('ascii')

    # Every function the catalog names must exist in the script.
    defined = set(m.group(1).lower() for m in re.finditer(r'(?im)^\s*function\s+([A-Za-z]+-[A-Za-z0-9]+)', script))
    needed = set()
    for c in catalog['checks']:
        for k in ('eval', 'runtimeFn', 'targetsFn'):
            if c.get(k):
                needed.add(c[k])
        req = (c.get('applies') or {}).get('requiresFn')
        if req:
            needed.add(req)
        for t in c.get('targets', []):
            if t.get('fn'):
                needed.add(t['fn'])
    missing = sorted(f for f in needed if f.lower() not in defined)
    if missing:
        sys.exit('catalog references undefined functions: ' + ', '.join(missing))

    DIST.mkdir(exist_ok=True)
    sys.path.insert(0, str(ROOT / 'tools'))
    import compact
    compact_text = compact.strip(script)
    nodes = compact.check(script, compact_text)
    outs = []
    for name, text, flag in (('Palisade.Source.ps1', script, '--source'), ('Palisade.ps1', compact_text, '--compact')):
        out = DIST / name
        data = text.replace('\n', '\r\n').encode('ascii')
        out.write_bytes(data)
        outs.append((out, flag))
        print('built %s: %d lines, %d bytes, sha256 %s' % (out.relative_to(ROOT), text.count('\n'), len(data), hashlib.sha256(data).hexdigest()))
    print('%d functions; catalog functions referenced: %d (all defined); builds equivalent: %d syntax nodes identical' % (len(defined), len(needed), nodes))
    for args in (['--selftest'], []):
        r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'psbugs.py')] + args, capture_output=True, text=True)
        print(r.stdout.strip())
        if r.returncode != 0:
            sys.exit('psbugs failed')
    # What only shows when a line runs on Windows, checked against the published API instead: the XAML of the
    # windows against WPF (tools/xamlcheck.py), every .NET type and member against .NET Framework 4.8
    # (tools/netcheck.py), every cmdlet and parameter against Windows PowerShell 5.1 (tools/cmdletcheck.py).
    # tools/bindcheck.py checks what WPF never reports: a column or a row style bound to a property its rows do
    # not have. Each proves its rules on seeded defects first.
    run_tools([[ROOT / 'tools' / tool] for tool in ('xamlcheck.py', 'themecheck.py', 'netcheck.py', 'cmdletcheck.py', 'bindcheck.py')])
    # The Pester suites cannot run here; at least every test file must parse, or one typo hides a whole suite.
    # The scripts of tools/ and deploy/ run by hand, in a VM or on the PCs Palisade is deployed to: they must
    # parse too.
    tests = sorted((ROOT / 'tests').glob('*.ps1'))
    others = sorted((ROOT / 'tools').glob('*.ps1')) + sorted((ROOT / 'deploy').glob('*.ps1'))
    bad = []
    for tf in tests + others:
        stack = [compact._parse(tf.read_text(encoding='utf-8')).root_node]
        while stack:
            n = stack.pop()
            if n.type == 'ERROR' or n.is_missing:
                bad.append('%s:%d' % (tf.relative_to(ROOT).as_posix(), n.start_point[0] + 1))
            stack.extend(n.children)
    if bad:
        sys.exit('PowerShell files do not parse: ' + ', '.join(bad[:10]))
    print('test files parse: %d; scripts of tools/ and deploy/ parse: %d' % (len(tests), len(others)))
    # A test that names a function the script no longer has (after a rename, say) fails only when it runs.
    # Every Verb-PlNoun name in a test file must be a function of the script or of that test file.
    if stale_names("Mock Get-PlNoSuchThing { return }\nfunction script:Get-PlLocalThing { return }\nGet-PlLocalThing\n# Get-PlInComment\n", defined) != ['Get-PlNoSuchThing']:
        sys.exit('the stale-name check does not catch its seeded defect')
    stale = []
    for tf in sorted((ROOT / 'tests').glob('*.ps1')):
        stale += ['%s: %s' % (tf.name, n) for n in stale_names(tf.read_text(encoding='utf-8'), defined)]
    if stale:
        sys.exit('test files name functions that do not exist: ' + ', '.join(stale[:10]))
    print('test files name only functions that exist')
    # The same for check ids (R-86): a test that asks for a check the catalog does not have gets nothing back,
    # and its assertion passes without testing anything. Ids that tests invent on purpose are listed here.
    invented = {'MSB-1', 'FW-TEST'}
    ids = {c['id'].upper() for c in catalog['checks']}
    prefixes = sorted({i.split('-')[0] for i in ids})
    id_re = re.compile(r"'((?:%s)-[A-Z0-9]+)'" % '|'.join(prefixes))
    if not id_re.search("Get-PlCheckById 'NET-NOSUCHCHECK'") or 'NET-NOSUCHCHECK' in ids:
        sys.exit('the check-id check does not see its seeded defect')
    ghost = []
    for tf in sorted((ROOT / 'tests').glob('*.Tests.ps1')):
        for m in id_re.finditer(tf.read_text(encoding='utf-8')):
            if m.group(1).upper() not in ids and m.group(1) not in invented:
                ghost.append('%s: %s' % (tf.name, m.group(1)))
    if ghost:
        sys.exit('test files name check ids the catalog does not have: ' + ', '.join(sorted(set(ghost))[:10]))
    print('test files name only check ids that exist')
    # ...and a function that exists only below the engine boundary does not exist for a suite either (R-74).
    seeded = "function Get-PlEarly { return }\nif ($EngineOnly) { return }\nfunction Get-PlLate { return }\n"
    if late_names("Get-PlEarly\nMock Get-PlLate { return }\n", seeded) != ['Get-PlLate']:
        sys.exit('the engine-boundary check does not catch its seeded defect')
    late = []
    for tf in sorted((ROOT / 'tests').glob('*.ps1')):
        late += ['%s: %s' % (tf.name, n) for n in late_names(tf.read_text(encoding='utf-8'), script)]
    if late:
        sys.exit('test files use functions defined below the engine boundary: ' + ', '.join(late[:20]))
    print('test files use only functions defined above the engine boundary')
    pdir = DIST / 'profiles'
    pdir.mkdir(exist_ok=True)
    for old in pdir.glob('*.json'):
        old.unlink()
    for src in sorted((ROOT / 'profiles').glob('*.json')):
        (pdir / src.name).write_bytes(src.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
    print('copied %d shipped profiles to dist/profiles' % len(list(pdir.glob('*.json'))))
    # Command-line model: invariants over every combination, the 1.3.0 ports must still fail, every mutant must
    # die, and tests/cli_corpus.json is rewritten for tests/Cli.Tests.ps1 to replay against the real functions.
    # Engine operations in every order (tests/seq_harness.py) and the text that reaches screens, reports and
    # spreadsheets (tests/text_harness.py): invariants, wrong ports that must be caught, and a corpus each for
    # tests/Sequences.Tests.ps1 and tests/Text.Tests.ps1.
    # The commands of a listed row (tests/item_harness.py): what the details window and the context menu offer for
    # every check in every state, against the planner; corpus for tests/Items.Tests.ps1.
    # Startup locations that are normally empty or fixed, network providers and hidden tasks (tests/asep_harness.py):
    # the port of the collectors over a labelled corpus of small registries; corpus for tests/Watched.Tests.ps1.
    # tests/test_rules.py is the mirror of the heuristics that harness builds on, so it runs first.
    # Software past its end of support, Store packages and the Windows release table (tests/soft_harness.py);
    # corpus for tests/Software.Tests.ps1.
    # What Palisade ends, removes or moves (a process, a WMI subscription, a share, a Startup file), and the two
    # comparisons that decide what counts as part of Windows (tests/action_harness.py); corpus for
    # tests/Actions.Tests.ps1.
    # Each writes its own corpus only, so they run next to each other. Two exceptions: the mirror of the heuristics
    # goes first, and the text harness goes last and alone, because it measures how long the patterns take.
    run_tools([[ROOT / 'tests' / 'test_rules.py']])
    run_tools([[ROOT / 'tests' / 'cli_harness.py', '--write-corpus']] +
              [[ROOT / 'tests' / n, '--corpus'] for n in ('seq_harness.py', 'item_harness.py', 'asep_harness.py', 'soft_harness.py', 'action_harness.py')])
    run_tools([[ROOT / 'tests' / 'text_harness.py', '--corpus']])
    # The risk catalog (docs/Palisade-RiskCatalog.md and .csv) and the applicability tables of Windows 10 and 11,
    # written from the catalog just built (tools/export_catalog.py, which runs tools/export_applicability.py).
    # Until 1.28.1 that was a step after the build, and 1.28.0 was merged with the three documents naming 1.27.0.
    r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'export_catalog.py')], capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr.strip())
        sys.exit('export_catalog.py failed')
    # What the documents state (parameters, counts, the version, the files of the layout) against the script and
    # the catalog just built (tools/doccheck.py).
    r = subprocess.run([sys.executable, str(ROOT / 'tools' / 'doccheck.py')], capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr.strip())
        sys.exit('doccheck failed')
    if lint:
        rc = 0
        for out, flag in outs:
            rc |= subprocess.run([sys.executable, str(ROOT / 'tools' / 'pslint.py'), str(out), flag]).returncode
        sys.exit(rc)


if __name__ == '__main__':
    main()
