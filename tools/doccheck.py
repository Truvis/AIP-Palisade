#!/usr/bin/env python3
"""
What the documents say, checked against what the script and the catalog hold. No PowerShell needed.

A count in the README, a parameter in an example or a file in the layout list goes stale without anything
failing: 1.6.0 shipped a README that still gave the check counts of the release before until a read-through
caught it. This tool makes those statements part of the build.

Rules:
  K1  every parameter of the script has a .PARAMETER section in the script help, and every section names one
  K2  every -Name on a Palisade command line (the help examples, the command lines of the About window, the
      README's code blocks and its "Command line" section, the code blocks of deploy/DEPLOY.md) is a parameter
      of the script, an alias of one, or a common parameter; what stands before the script file on such a line
      is for powershell.exe and is left alone, and so is a line of another script, such as Install-Palisade.ps1
  K3  every parameter of the script is named in the README's "Command line" section
  K4  the counts the README and the script help state (checks, curated, generated from the baseline, quick
      toggles, built-in profiles, the ATT&CK version) are the counts of the catalog and the profiles, and every
      count of startup and load locations in the README is the number of rows of the rules (it said 81 from
      1.20.0 to 1.25.0, when there were 92 and then 91)
  K5  one version: the script variable, the script help, the README with its section "What is new in", and a section
      of docs/REVIEW.md
  K6  the README's layout names every tool, table, harness, corpus, suite, document and file of the deployment
      package (deploy/) that exists, and no file that does not
  K7  every data table under tools/ (*.json) is named in docs/THIRD-PARTY-NOTICES.md with where it came from
  K8  no command line that starts Palisade with "powershell.exe -File" passes a value with a colon, such as
      -Confirm:$false: Windows PowerShell 5.1 stops at it with "Cannot convert 'System.String' to the type
      'System.Management.Automation.SwitchParameter'" before the script runs (the -Restore example of the help
      did, up to 1.26.2). "-Command" and "pwsh.exe -File" take it.
  K9  the figures the README repeats are those of the data, wherever they stand: the checks in every profile (its
      table gave 122 for Essential when the profile had 132), the kinds of target, the checks Palisade writes and
      only reads, the checks in the Lockdown category, those that read the inventory and those that compare user
      rights, and the notes that were verified
  K10 every picture and every link inside the README leads somewhere, and every picture in docs/screens is shown

    python3 tools/doccheck.py                 # check the project, exit 1 on any finding
    python3 tools/doccheck.py --selftest      # every rule must catch its seeded defect and pass the clean twin
"""
import json
import pathlib
import re
import sys

import profiles_src

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMON = {'Confirm', 'WhatIf', 'Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'ErrorVariable', 'OutVariable'}
INTERNAL = {'EngineOnly'}
WORDS = {'one': 1, 'two': 2, 'three': 3, 'four': 4, 'five': 5, 'six': 6, 'seven': 7, 'eight': 8, 'nine': 9, 'ten': 10,
         'eleven': 11, 'twelve': 12, 'thirteen': 13, 'fourteen': 14, 'fifteen': 15}
# Palisade.ps1 and Palisade.Source.ps1, not Install-Palisade.ps1 or Uninstall-Palisade.ps1.
SCRIPT_RE = re.compile(r'(?<![\w-])Palisade(?:\.Source)?\.ps1["\']?')
FLAG_RE = re.compile(r'(?<![\w$.-])-([A-Za-z][A-Za-z0-9]+)')
# Windows PowerShell started with -File (not pwsh, not -Command), and a parameter given a value after a colon.
FILE51_RE = re.compile(r'(?i)(?<![\w-])powershell(?:\.exe)?\b(?:(?!\s-(?:Command|c)\b).)*\s-File\b')
COLON_RE = re.compile(r'(?<![\w$.-])-([A-Za-z][A-Za-z0-9]*:\S+)')

FINDINGS = []
STATS = {'parameters': 0, 'lines': 0, 'flags': 0, 'counts': 0, 'files': 0}


def find(rule, where, msg):
    FINDINGS.append((rule, where, msg))


def number(text):
    text = text.strip().lower()
    return int(text) if text.isdigit() else WORDS.get(text)


# ---------------------------------------------------------------- the script

def script_facts(header):
    """Parameters, aliases, .PARAMETER names, version strings and example lines of the script header."""
    pm = re.search(r'\[CmdletBinding\([^)]*\)\]\s*param\((.*?)\n\)', header, re.S)
    params, aliases = [], {}
    if pm:
        pending = []
        for line in pm.group(1).splitlines():
            am = re.search(r"\[Alias\(([^)]*)\)\]", line)
            if am:
                pending += re.findall(r"'(\w+)'", am.group(1))
            vm = re.search(r'\$(\w+)\s*(?:=|,|$)', line)
            if vm:
                params.append(vm.group(1))
                for a in pending:
                    aliases[a] = vm.group(1)
                pending = []
    help_end = header.find('#>')
    helptext = header[:help_end if help_end > 0 else 0]
    sections = re.findall(r'(?m)^\.PARAMETER\s+(\w+)\s*$', helptext)
    examples = []
    for m in re.finditer(r'(?ms)^\.EXAMPLE\s*\n(.*?)(?=^\.[A-Z]+\b|\Z)', helptext):
        first = next((ln.strip() for ln in m.group(1).splitlines() if ln.strip()), '')
        examples.append(first)
    return {
        'params': params, 'aliases': aliases, 'sections': sections, 'examples': examples, 'help': helptext,
        'version': (re.search(r"\$script:PlVersion\s*=\s*'([^']+)'", header) or [None, ''])[1],
        'helpversion': (re.search(r'(?m)^\s*Version\s*:\s*(\S+)', helptext) or [None, ''])[1],
    }


def about_lines(report_src):
    m = re.search(r'\$script:PlAboutCommands = @\((.*?)\n\)', report_src, re.S)
    return re.findall(r"Args = '([^']*)'", m.group(1)) if m else None


# ---------------------------------------------------------------- the rules

def k1(facts):
    for p in facts['params']:
        STATS['parameters'] += 1
        if p not in facts['sections']:
            find('K1', 'script help', 'the parameter -%s has no .PARAMETER section' % p)
    for s in facts['sections']:
        if s not in facts['params']:
            find('K1', 'script help', '.PARAMETER %s names no parameter of the script' % s)
    for s in sorted({x for x in facts['sections'] if facts['sections'].count(x) > 1}):
        find('K1', 'script help', '.PARAMETER %s is there twice' % s)


def flags_of(line, known, where, whole=False):
    """Checks the -Names after the script file on a command line (or on the whole text with whole=True)."""
    part = line
    if not whole:
        m = SCRIPT_RE.search(line)
        if not m:
            return False
        part = line[m.end():]
    # The command ends at a pipe or at the end of its statement: what follows '; ' is another command.
    part = re.split(r' \| |;\s', part)[0] if not whole else part
    if not whole and FILE51_RE.search(line[:m.start()]):
        for v in COLON_RE.findall(part):
            find('K8', where, 'powershell.exe -File cannot pass -%s: use -Command "& ...; exit $LASTEXITCODE": %s' % (v, line.strip()[:110]))
    STATS['lines'] += 1
    for f in FLAG_RE.findall(part):
        STATS['flags'] += 1
        if f not in known:
            find('K2', where, '-%s is not a parameter of the script: %s' % (f, line.strip()[:110]))
    return True


def k2(facts, about, readme, guides=None):
    known = set(facts['params']) | set(facts['aliases']) | COMMON
    for name, text in sorted((guides or {}).items()):
        for block in re.findall(r'(?ms)^```[a-z]*\n(.*?)^```', text):
            for line in block.splitlines():
                if not line.lstrip().startswith('#'):
                    flags_of(line, known, name + ' code block')
    for ex in facts['examples']:
        if not flags_of(ex, known, 'help example'):
            find('K2', 'help example', 'an example that does not run Palisade: %s' % ex[:90])
    if about is None:
        find('K2', 'About window', 'the command list $script:PlAboutCommands was not found')
    else:
        for a in about:
            flags_of(a, known, 'About window', whole=True)
    for block in re.findall(r'(?ms)^```[a-z]*\n(.*?)^```', readme):
        for line in block.splitlines():
            if not line.lstrip().startswith('#'):
                flags_of(line, known, 'README code block')
    section = readme_section(readme, 'Command line')
    if section is None:
        find('K2', 'README', 'the section "Command line" was not found')
        return
    prose = re.sub(r'(?ms)^```.*?^```', '', section)
    for span in re.findall(r'`([^`\n]+)`', prose):
        if span.lstrip().startswith('-') or SCRIPT_RE.search(span):
            flags_of(span, known, 'README "Command line"', whole=not SCRIPT_RE.search(span))


def readme_section(readme, title):
    m = re.search(r'(?ms)^## ' + re.escape(title) + r'\s*\n(.*?)(?=^## |\Z)', readme)
    return m.group(1) if m else None


def k3(facts, readme):
    section = readme_section(readme, 'Command line') or ''
    named = set(FLAG_RE.findall(section))
    for p in facts['params']:
        if p not in INTERNAL and p not in named:
            find('K3', 'README "Command line"', 'the parameter -%s is not named there' % p)


def k4(facts, readme, catalog, profiles, rules):
    checks = catalog['checks']
    baseline = sum(1 for c in checks if c['id'].startswith('MSB-'))
    want = {'checks': len(checks), 'curated': len(checks) - baseline, 'baseline': baseline,
            'toggles': sum(1 for c in checks if c.get('toggle')), 'profiles': len(profiles), 'attack': catalog['attackVersion'],
            'asep': len(rules.get('asep', []))}
    stated = [
        ('README', readme, r'runs (\d+) checks: (\d+) curated checks.*?plus (\d+) checks generated from', ('checks', 'curated', 'baseline')),
        ('README', readme, r'Quick hardening \| (\d+) switches', ('toggles',)),
        ('README', readme, r'the (\w+) shipped profiles', ('profiles',)),
        ('README', readme, r'Enterprise ATT&CK v(\d+(?:\.\d+)*)', ('attack',)),
        ('script help', facts['help'], r'against (\d+) checks: (\d+) curated checks.*?and (\d+) generated from', ('checks', 'curated', 'baseline')),
        ('script help', facts['help'], r'(\w+) are built in', ('profiles',)),
    ]
    for where, text, pattern, names in stated:
        m = re.search(pattern, text, re.S)
        if not m:
            find('K4', where, 'the sentence that states %s was not found (pattern %s); reword the check with the document' % (', '.join(names), pattern))
            continue
        for name, got in zip(names, m.groups()):
            STATS['counts'] += 1
            have = got if name == 'attack' else number(got)
            if have != want[name]:
                find('K4', where, 'says %s for %s, the catalog has %s' % (got, name, want[name]))
    # A count said in many places is checked in every one of them.
    said = re.findall(r'(\d+) startup and load locations', readme)
    if not said:
        find('K4', 'README', 'no sentence states the number of startup and load locations; reword the check with the document')
    for got in said:
        STATS['counts'] += 1
        if number(got) != want['asep']:
            find('K4', 'README', 'says %s startup and load locations, the rules have %s' % (got, want['asep']))


def slug(heading):
    """The anchor GitHub gives a heading: lower case, punctuation dropped, blanks as hyphens."""
    return re.sub(r'[^\w\- ]', '', heading.lower()).strip().replace(' ', '-')


def figures(catalog, resolved, kinds):
    """What the README may say for each figure: name -> (pattern whose groups are the figures, their values)."""
    checks = catalog['checks']
    # targetsFn: the settings are worked out on the PC (NET-NETBT per network card, ACCT-PWREQ per account).
    writes = sum(1 for c in checks if c.get('targetsFn') or any(not t.get('readonly') for t in c.get('targets', [])))
    evals = [str(c.get('eval') or '') for c in checks]
    verified = sum(1 for c in checks if c.get('effBasis') == 'VERIFIED')
    fig = {
        'the kinds of target': (r'(\d+) (?:kinds of target|target kinds)|There are (\d+) kinds', (kinds, kinds)),
        'the checks Palisade writes': (r'A check Palisade writes \((\d+) of (\d+)\)', (writes, len(checks))),
        'the checks Palisade only reads': (r'A check Palisade only reads \((\d+)\)', (len(checks) - writes,)),
        'the checks of the Lockdown category': (r'Lockdown \(opt-in\)\*\* holds (\w+) switches', (sum(1 for c in checks if c['id'].startswith('LOCK-')),)),
        'the checks that read the inventory': (r'(\d+) read the inventory', (evals.count('Test-PlInventoryFinding'),)),
        'the checks that compare user rights': (r'(\d+) compare user rights', (evals.count('Test-PlUserRightBaseline'),)),
        'the verified notes': (r'(\d+) of the (\d+) notes are verified', (verified, len(checks))),
    }
    for name, count in resolved.items():
        fig['the profile ' + name] = (r'(?m)^\| ' + re.escape(name) + r' \| [^|]*\| (\d+) \|', (count,))
    return fig


def k9(readme, fig):
    # The release history says what was true then, so it is left out.
    text = re.sub(r'(?ms)^## Release history.*?(?=^## )', '', readme)
    for name, (pattern, want) in fig.items():
        hits = list(re.finditer(pattern, text))
        if not hits:
            find('K9', 'README', 'no sentence states %s (pattern %s); reword the check with the document' % (name, pattern))
        for m in hits:
            for got, have in zip(m.groups(), want):
                if got is None:
                    continue
                STATS['counts'] += 1
                if number(got) != have:
                    find('K9', 'README', 'says %s for %s, the data have %s' % (got, name, have))


def k10(readme, pictures):
    anchors = {slug(h) for h in re.findall(r'(?m)^#+ (.+)$', readme)}
    for a in re.findall(r'(?:\]\(|href=")#([^)"]+)', readme):
        if a not in anchors:
            find('K10', 'README', 'the link #%s leads to no heading' % a)
    shown = set(re.findall(r'(?:\]\(|src=")docs/screens/([^)"]+)', readme))
    for f in sorted(shown - pictures):
        find('K10', 'README', 'the picture docs/screens/%s does not exist' % f)
    for f in sorted(pictures - shown):
        find('K10', 'README', 'the picture docs/screens/%s is not shown' % f)


def k5(facts, readme, review):
    v = facts['version']
    if not v:
        find('K5', 'script', '$script:PlVersion was not found')
        return
    if facts['helpversion'] != v:
        find('K5', 'script help', 'Version : %s, the script says %s' % (facts['helpversion'], v))
    if v not in readme:
        find('K5', 'README', 'does not mention version %s' % v)
    if not re.search(r'(?m)^## What is new in ' + re.escape(v) + r'$', readme):
        find('K5', 'README', 'has no section "What is new in %s"' % v)
    if not re.search(r'(?m)^#+ .*' + re.escape(v), review):
        find('K5', 'docs/REVIEW.md', 'has no heading for version %s' % v)


def k6(readme, files):
    layout = readme_section(readme, 'Layout')
    if layout is None:
        find('K6', 'README', 'the section "Layout" was not found')
        return
    for f in sorted(files):
        STATS['files'] += 1
        short = f.split('/')[-1]
        if f not in layout and short not in layout:
            find('K6', 'README "Layout"', '%s exists and is not named' % f)
    for m in re.finditer(r'(?<![\w/.-])((?:tools|tests|docs|dist|profiles|src|deploy)/[\w./-]*\w)', layout):
        name = m.group(1)
        if '.' in name.split('/')[-1] and name not in files:
            find('K6', 'README "Layout"', '%s is named and does not exist' % name)
    for m in re.finditer(r'(?<![\w/.-])([\w-]+\.(?:py|ps1|json|md))\b', layout):
        if not any(f.endswith('/' + m.group(1)) for f in files):
            find('K6', 'README "Layout"', '%s is named and does not exist' % m.group(1))


def k7(notices, tables):
    for t in sorted(tables):
        if t not in notices:
            find('K7', 'docs/THIRD-PARTY-NOTICES.md', '%s is a data table of the build and is not named with its source' % t)


def project_files():
    out = set()
    for pat in ('tools/*.py', 'tools/*.ps1', 'tools/*.json', 'tests/*.Tests.ps1', 'tests/*_harness.py', 'tests/*corpus.json', 'tests/*.py', 'tests/*.ps1', 'docs/*.md', 'deploy/*'):
        for p in ROOT.glob(pat):
            out.add(str(p.relative_to(ROOT)).replace('\\', '/'))
    out |= {'dist/Palisade.ps1', 'dist/Palisade.Source.ps1'}
    return out


def check_project():
    header = (ROOT / 'src' / '00_header.ps1').read_text(encoding='ascii')
    facts = script_facts(header)
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    review = (ROOT / 'docs' / 'REVIEW.md').read_text(encoding='utf-8')
    notices = (ROOT / 'docs' / 'THIRD-PARTY-NOTICES.md').read_text(encoding='utf-8')
    catalog = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))
    profiles = json.loads((ROOT / 'gen' / 'profiles.json').read_text(encoding='ascii'))
    rules = json.loads((ROOT / 'gen' / 'rules.json').read_text(encoding='utf-8'))
    about = about_lines((ROOT / 'src' / '70_report.ps1').read_text(encoding='ascii'))
    guides = {'deploy/DEPLOY.md': (ROOT / 'deploy' / 'DEPLOY.md').read_text(encoding='utf-8')}
    files = project_files()
    k1(facts)
    k2(facts, about, readme)
    k3(facts, readme)
    k4(facts, readme, catalog, profiles, rules)
    k5(facts, readme, review)
    k6(readme, files)
    k7(notices, {f for f in files if f.startswith('tools/') and f.endswith('.json')})
    index = {c['id']: c for c in catalog['checks']}
    resolved = {p['profile']['name']: len(profiles_src.resolve(p['profile'], catalog, index)) for p in profiles}
    changes = (ROOT / 'src' / '50_changes.ps1').read_text(encoding='ascii')
    kinds = len(re.findall(r"'\w+'", re.search(r'\$script:PlKnownKinds = @\((.*?)\)', changes, re.S).group(1)))
    k9(readme, figures(catalog, resolved, kinds))
    k10(readme, {f.name for f in (ROOT / 'docs' / 'screens').iterdir()})


# ---------------------------------------------------------------- seeded defects

HEADER = '''<#
.SYNOPSIS
    Seed.
.DESCRIPTION
    Scans against 3 checks: 2 curated checks (x) and 1 generated from the baseline. Two are built in.
.PARAMETER NoGui
    Scan.
.PARAMETER Apply
    Apply.
.PARAMETER EngineOnly
    Internal.
.EXAMPLE
    powershell.exe -NoProfile -File .\\Palisade.ps1 -NoGui
.NOTES
    Version : 9.1.0
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Alias('Scan')]
    [switch]$NoGui,
    [switch]$Apply,
    [switch]$EngineOnly
)
$script:PlVersion = '9.1.0'
'''
README = '''# Seed
## What is new in 9.1.0
It runs 3 checks: 2 curated checks with notes, plus 1 checks generated from the baseline. Enterprise ATT&CK v1.0. Version 9.1.0.
It reads 2 startup and load locations.
| Quick hardening | 1 switches |
| Running | the 2 startup and load locations |
There are 2 kinds. [Layout](#layout) ![one](docs/screens/a.png)
| A check Palisade writes (1 of 3) | x |
| A check Palisade only reads (2) | x |
**Lockdown (opt-in)** holds one switches, 1 read the inventory, 0 compare user rights, 1 of the 3 notes are verified.
| Basic | Essential | 2 | x |
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Palisade.ps1 -NoGui
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\Install-Palisade.ps1 -Destination D:\\P
```
## Command line
| Scan | `-NoGui` (alias `-Scan`) |
| Apply | `-Apply` with `-Confirm:$false` |
## Layout
```
dist/profiles/   the two shipped profiles
tools/a.py       a tool;  tools/t.json  a table
```
'''
REVIEW = '# Review\n## 9.1.0\n'
NOTICES = 'tools/t.json comes from somewhere.\n'
CATALOG = {'attackVersion': '1.0', 'checks': [{'id': 'A-1', 'toggle': 'x', 'targets': [{'kind': 'Registry'}], 'effBasis': 'VERIFIED'},
                                               {'id': 'LOCK-2', 'eval': 'Test-PlInventoryFinding'}, {'id': 'MSB-1'}]}
RULES = {'asep': [{'id': 'R1'}, {'id': 'R2'}]}
GUIDE = ('```powershell\npowershell.exe -NoProfile -File "C:\\P\\Palisade.ps1" -Scan\n'
         'powershell.exe -NoProfile -Command "& \'C:\\P\\Palisade.ps1\' -Apply -Confirm:$false; exit $LASTEXITCODE"\n'
         'pwsh.exe -NoProfile -File "C:\\P\\Palisade.ps1" -Apply -Confirm:$false\n```\n')
ABOUT = "$script:PlAboutCommands = @(\n    [pscustomobject]@{ What = 'Scan'; Args = '-NoGui' }\n)\n"
FILES = {'tools/a.py', 'tools/t.json'}


def run_seed(header=HEADER, readme=README, review=REVIEW, notices=NOTICES, catalog=None, profiles=(1, 2), about=ABOUT, files=None, rules=None, guide=GUIDE, kinds=2, resolved=2, pictures=('a.png',)):
    del FINDINGS[:]
    facts = script_facts(header)
    files = FILES if files is None else files
    k1(facts)
    k2(facts, about_lines(about), readme, {'deploy/DEPLOY.md': guide})
    k3(facts, readme)
    k4(facts, readme, catalog or CATALOG, list(profiles), rules or RULES)
    k5(facts, readme, review)
    k6(readme, files)
    k7(notices, {f for f in files if f.endswith('.json')})
    k9(readme, figures(catalog or CATALOG, {'Basic': resolved}, kinds))
    k10(readme, set(pictures))
    return list(FINDINGS)


SEEDS = [
    ('K1', 'a parameter without a help section', dict(header=HEADER.replace('.PARAMETER Apply\n    Apply.\n', ''))),
    ('K1', 'a help section for a parameter that is gone', dict(header=HEADER.replace('.PARAMETER Apply', '.PARAMETER Aply'))),
    ('K2', 'a help example with a parameter that does not exist', dict(header=HEADER.replace('Palisade.ps1 -NoGui', 'Palisade.ps1 -NoGui -Fast'))),
    ('K2', 'a README command line with a misspelt parameter', dict(readme=README.replace('Palisade.ps1 -NoGui', 'Palisade.ps1 -NoGiu'))),
    ('K2', 'a deployment guide command line with a misspelt parameter', dict(guide=GUIDE.replace('-Scan', '-Scna'))),
    ('K2', 'a parameter in the command-line table that does not exist', dict(readme=README.replace('`-Apply` with', '`-Aply` `-Apply` with'))),
    ('K2', 'an About command line with a parameter that does not exist', dict(about=ABOUT.replace("'-NoGui'", "'-NoGui -Report'"))),
    ('K3', 'a parameter the README does not name', dict(readme=README.replace('| Apply | `-Apply` with `-Confirm:$false` |\n', ''))),
    ('K4', 'a stale check count in the README', dict(readme=README.replace('runs 3 checks', 'runs 2 checks'))),
    ('K4', 'a stale curated count in the script help', dict(header=HEADER.replace('2 curated', '1 curated'))),
    ('K4', 'a stale profile count', dict(profiles=(1, 2, 3))),
    ('K4', 'a stale toggle count', dict(readme=README.replace('1 switches', '4 switches'))),
    ('K4', 'a stale ATT&CK version', dict(catalog=dict(CATALOG, attackVersion='2.0'))),
    ('K4', 'a reworded sentence the check no longer finds', dict(readme=README.replace('It runs 3 checks:', 'It has 3 checks:'))),
    ('K4', 'a startup location count that lags in one place of two', dict(readme=README.replace('the 2 startup and load', 'the 3 startup and load'))),
    ('K4', 'startup locations added to the rules and not to the README', dict(rules={'asep': [{'id': 'R1'}, {'id': 'R2'}, {'id': 'R3'}]})),
    ('K4', 'no sentence states the startup location count', dict(readme=README.replace(' startup and load locations', ' places'))),
    ('K5', 'a help version that lags', dict(header=HEADER.replace('Version : 9.1.0', 'Version : 9.0.0'))),
    ('K5', 'a README whose news are those of the version before', dict(readme=README.replace('new in 9.1.0', 'new in 9.0.0'))),
    ('K5', 'a review without a section for the version', dict(review='# Review\n## 9.0.0\n')),
    ('K6', 'a tool the layout does not name', dict(files=FILES | {'tools/b.py'})),
    ('K6', 'a file of the deployment package the layout does not name', dict(files=FILES | {'deploy/Setup.ps1'})),
    ('K6', 'a file the layout names that is gone', dict(files={'tools/t.json'})),
    ('K7', 'a data table without a notice', dict(notices='nothing\n')),
    ('K8', 'a help example that passes -Confirm:$false after powershell.exe -File', dict(header=HEADER.replace('Palisade.ps1 -NoGui', 'Palisade.ps1 -NoGui -Confirm:$false'))),
    ('K8', 'a guide command line that does the same', dict(guide=GUIDE.replace('Palisade.ps1" -Scan', 'Palisade.ps1" -Scan -WhatIf:$false'))),
    ('K9', 'a profile that grew and a table that did not', dict(resolved=3)),
    ('K9', 'a kind of target added and not counted', dict(kinds=3)),
    ('K9', 'a stale count of the checks Palisade writes', dict(readme=README.replace('(1 of 3)', '(2 of 3)'))),
    ('K9', 'a stale count of the Lockdown switches', dict(readme=README.replace('holds one', 'holds two'))),
    ('K9', 'a stale count of verified notes', dict(readme=README.replace('1 of the 3 notes', '2 of the 3 notes'))),
    ('K9', 'a figure whose sentence is gone', dict(readme=README.replace('1 read the inventory', 'some read the inventory'))),
    ('K10', 'a link to a heading that is gone', dict(readme=README.replace('(#layout)', '(#lay-out)'))),
    ('K10', 'a picture that does not exist', dict(pictures=())),
    ('K10', 'a picture nobody shows', dict(pictures=('a.png', 'b.png'))),
]


def selftest():
    bad = 0
    clean = run_seed()
    if clean:
        print('doccheck selftest: the clean documents are reported: %s' % clean[0][2])
        bad += 1
    for rule, what, change in SEEDS:
        got = run_seed(**change)
        if not any(f[0] == rule for f in got):
            print('doccheck selftest: %s NOT caught: %s' % (rule, what))
            bad += 1
    del FINDINGS[:]
    for k in STATS:
        STATS[k] = 0
    if bad:
        return False
    rules = sorted({s[0] for s in SEEDS})
    print('doccheck selftest: %d seeded defects over %d rules (%s), each caught, and the clean documents passed' % (len(SEEDS), len(rules), ', '.join(rules)))
    return True


def main():
    if not selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    check_project()
    for rule, where, msg in FINDINGS:
        print('%s %s: %s' % (rule, where, msg))
    print('doccheck: %d parameters, %d command lines with %d parameters named, %d stated counts, %d files against the layout; %d finding(s)'
          % (STATS['parameters'], STATS['lines'], STATS['flags'], STATS['counts'], STATS['files'], len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
