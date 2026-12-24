#!/usr/bin/env python3
"""
Software past its end of support, Store packages, and the table of Windows releases: the Python port of
Get-PlEolFinding and New-PlStoreAppItem (src/60_inventory.ps1) over a labelled corpus, and a check of
$script:PlReleaseTable (src/05_data.ps1).

Every case carries a label written by hand: the severity an installed program or a package must be reported
at, or none. The day the cases are judged by is fixed, so the corpus does not change with the calendar.

  positive   a product whose updates have ended, or a package of the kind the reporting describes
  negative   supported versions and look-alike names: must not be reported
  variation  the same written another way
  gap        a miss this version is known to have

Rules checked:
  T1  every case gets its labelled verdict
  T2  every rule of the end-of-support table has a case that reports it
  T3  an app that Windows lets be removed offers "Remove app" on a package name the provider accepts; a system
      app and one marked as not removable offer nothing
  T4  the corpus tells wrong rules from the right one (V1 to V7)
  T5  the Windows release table: builds are unique, dates are dates, an edition never ends before Home and
      Pro, and the IoT LTSC date is not before the LTSC date

    python3 tests/soft_harness.py            # run the checks
    python3 tests/soft_harness.py --corpus   # also write tests/soft_corpus.json for tests/Software.Tests.ps1
"""
import argparse
import datetime
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import test_rules as tr  # noqa: E402

RULES = tr.rules
EOL = RULES['eol']
OLD_DAYS = RULES['eolOldDays']
TODAY = datetime.date(2026, 12, 3)
PROBLEMS = []


def problem(rule, msg):
    PROBLEMS.append('%s  %s' % (rule, msg))


# ------------------------------------------------------------------ port
def eol_finding(kind, name, today=TODAY, opts=None):
    opts = opts or {}
    for e in EOL:
        if e['kind'] != kind:
            continue
        pattern = e['re']
        if opts.get('prefix_only'):
            pattern = pattern.rstrip('$')
        m = re.search(pattern, name)
        if not m:
            continue
        end = e.get('end', '')
        if not end:
            end = e['ends'].get('.'.join(m.groups()), '')
            if not end and opts.get('unknown_is_old'):
                end = '2000-01-01'
        if not end:
            return None
        day = datetime.date.fromisoformat(end)
        days = (today - day).days
        if days <= 0 and not opts.get('ignore_date'):
            return None
        sev = 'Medium' if (days > OLD_DAYS or opts.get('no_split')) else 'Low'
        when = day.strftime('%B %Y') if e.get('approx') else end
        return {'Id': e['id'], 'Product': e['product'], 'End': end, 'Severity': sev, 'Why': '%s has had no security updates since %s' % (e['product'], when)}
    return None


SEV_RANK = {'Critical': 5, 'High': 4, 'Medium': 3, 'Low': 2, 'Info': 1}
RANK_SEV = {v: k for k, v in SEV_RANK.items()}


def to_bool(v):
    if isinstance(v, bool):
        return v
    if v is None:
        return False
    return re.match(r'(?i)^(?:true|1|yes|on|enabled)$', str(v).strip()) is not None


def store_app_item(pkg, today=TODAY, opts=None):
    opts = opts or {}
    name = str(pkg.get('Name') or '')
    if not name:
        return None
    if (to_bool(pkg.get('IsFramework')) or to_bool(pkg.get('IsResourcePackage'))) and not opts.get('frameworks_listed'):
        return None
    kind = str(pkg.get('SignatureKind') or '')
    pub = str(pkg.get('Publisher') or '')
    cn = pub
    pm = re.search(r'(?i)(?:^|,\s*)CN=("[^"]*"|[^,]+)', pub)
    if pm:
        cn = pm.group(1).strip().strip('"')
    rank, findings, reasons = 0, [], []

    def flag(sev, why, check):
        nonlocal rank
        rank = max(rank, SEV_RANK[sev])
        reasons.append(why)
        if check not in findings:
            findings.append(check)

    microsoft = re.search(r'(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)', pub) is not None
    if to_bool(pkg.get('IsDevelopmentMode')):
        flag('Medium', 'Registered from a folder in developer mode, not installed as a signed package: whoever can write to that folder changes what the app runs', 'EXEC-STOREAPPS')
    elif kind == 'None':
        flag('Medium', 'The package is not signed', 'EXEC-STOREAPPS')
    elif kind == 'Developer' and (not microsoft or opts.get('microsoft_flagged')):
        flag('Low', 'Installed from outside the Microsoft Store (sideloaded); signed by ' + cn, 'EXEC-STOREAPPS')
    eol = eol_finding('appx', name, today, opts)
    if eol:
        flag(eol['Severity'], eol['Why'], 'UPD-EOLSOFT')
    if tr.rmm_match(name + ' ' + cn) is not None:
        flag('Medium', 'Remote access tool installed', 'RA-RMM')
    removable = (kind != 'System' or opts.get('system_removable')) and not to_bool(pkg.get('NonRemovable')) and re.match(r'^[A-Za-z0-9.\-]+$', name) is not None
    return {'Kind': 'StoreApp', 'Name': name, 'Location': str(pkg.get('PackageFullName') or ''), 'State': kind, 'Publisher': cn,
            'Severity': RANK_SEV[max(rank, 1)], 'FindingText': ', '.join(findings), 'ActionText': 'Remove app' if removable else '',
            'NonDefault': kind not in ('System', 'Store'), 'Reasons': reasons}


# ------------------------------------------------------------------ corpus
PROGRAMS = []
PACKAGES = []


def prog(name, sev, cls, src=''):
    PROGRAMS.append({'name': name, 'sev': sev, 'cls': cls, 'src': src})


def pkg(label, sev, findings, action, cls, src='', **fields):
    base = {'Name': '', 'PackageFullName': '', 'Publisher': 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US', 'Version': '1.0.0.0',
            'SignatureKind': 'Store', 'IsFramework': False, 'IsResourcePackage': False, 'NonRemovable': False, 'IsDevelopmentMode': False, 'InstallLocation': ''}
    base.update(fields)
    if not base['PackageFullName'] and base['Name']:
        base['PackageFullName'] = base['Name'] + '_' + base['Version'] + '_x64__8wekyb3d8bbwe'
    PACKAGES.append({'label': label, 'pkg': base, 'sev': sev, 'findings': findings, 'action': action, 'cls': cls, 'src': src})


# Installed programs. End dates: Adobe (Flash Player), Microsoft (Silverlight, Office, .NET), CISA TA16-105A (QuickTime).
prog('Adobe Flash Player 32 NPAPI', 'Medium', 'positive', 'Adobe: support ended 2020-12-31')
prog('Adobe Flash Player 32 PPAPI', 'Medium', 'positive')
prog('ADOBE FLASH PLAYER 32 ACTIVEX', 'Medium', 'variation')
prog('Adobe Shockwave Player 12.3', 'Medium', 'positive', 'INFERENCE: ended 2019-04-09')
prog('Microsoft Silverlight', 'Medium', 'positive', 'Microsoft: support ended 2021-10-12')
prog('QuickTime 7', 'Medium', 'positive', 'CISA TA16-105A (2016-04-14)')
prog('QuickTime', 'Medium', 'variation')
prog('Python 2.7.18 (64-bit)', 'Medium', 'positive', 'INFERENCE: python.org, 2020-01-01')
prog('Microsoft Office Professional Plus 2016', 'Medium', 'positive', 'Microsoft: support ended 2025-10-14')
prog('Microsoft Office Professional Plus 2019 - en-us', 'Medium', 'positive')
prog('Microsoft Office LTSC Professional Plus 2021 - en-us', 'Low', 'positive', 'Microsoft: support ended 2026-10-13, less than a year before the day of the corpus')
prog('Microsoft Office Standard 2010', 'Medium', 'positive', 'INFERENCE: ended 2020-10-13')
prog('Microsoft Visio Professional 2013', 'Medium', 'positive', 'INFERENCE: ended 2023-04-11')
prog('Microsoft .NET Runtime - 6.0.36 (x64)', 'Medium', 'positive', 'Microsoft: .NET 6 ended 2024-11-12')
prog('Microsoft Windows Desktop Runtime - 8.0.11 (x64)', 'Low', 'positive', 'Microsoft: .NET 8 ended 2026-11-10')
prog('Microsoft ASP.NET Core 7.0.20 - Shared Framework (x64)', 'Medium', 'positive')
prog('Microsoft .NET Core Runtime - 3.1.32 (x64)', 'Medium', 'positive')
prog('Microsoft .NET Core 2.1.30 - Runtime (x64)', 'Medium', 'variation')
prog('Microsoft .NET SDK 9.0.101 (x64)', 'Low', 'positive')
prog('Microsoft .NET Host FX Resolver - 5.0.17 (x86)', 'Medium', 'variation')
prog('Microsoft .NET Runtime - 10.0.1 (x64)', '', 'negative', 'supported until 2028-11-14')
prog('Microsoft Windows Desktop Runtime - 11.0.0 (x64)', '', 'negative')
prog('Microsoft .NET Runtime - 12.0.0 (x64)', '', 'negative', 'a version the table does not hold yet')
prog('Microsoft .NET Framework 4.8.1 SDK', '', 'negative', '.NET Framework is serviced with Windows')
prog('Microsoft .NET Framework 4.8 Targeting Pack', '', 'negative')
prog('Microsoft 365 Apps for enterprise - en-us', '', 'negative')
prog('Microsoft Office LTSC Professional Plus 2024 - en-us', '', 'negative')
prog('Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.40664', '', 'negative')
prog('Microsoft SQL Server 2019 (64-bit)', '', 'negative')
prog('Python 3.12.4 (64-bit)', '', 'negative')
prog('Python Launcher', '', 'negative')
prog('QuickTime Alternative 3.2.2', '', 'negative', 'a codec pack of another publisher')
prog('Adobe Acrobat (64-bit)', '', 'negative')
prog('Silverlight Toolkit for Designers', '', 'negative')
prog('Flash Player Projector', '', 'gap', 'a name that does not begin with the publisher is not recognised')

RANDO = 'CN=Rando Software LLC, O=Rando Software LLC, L=Austin, S=Texas, C=US'
pkg('sideloaded, signed by another publisher', 'Low', 'EXEC-STOREAPPS', 'Remove app', 'positive', 'Microsoft Threat Intelligence, December 2023 (INFERENCE: not read again)',
    Name='RandoSoftware.PdfTools', SignatureKind='Developer', Publisher=RANDO)
pkg('not signed', 'Medium', 'EXEC-STOREAPPS', 'Remove app', 'positive', Name='Unsigned.Sample', SignatureKind='None', Publisher='CN=Someone, OID.2.25.311729368913984317654407730594956997722=1')
pkg('registered from a folder in developer mode', 'Medium', 'EXEC-STOREAPPS', 'Remove app', 'positive',
    Name='DevMode.LooseApp', SignatureKind='None', IsDevelopmentMode=True, Publisher='CN=dev', InstallLocation='C:\\Users\\alice\\source\\app\\bin\\AppX')
pkg('retired app: Paint 3D', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', 'Microsoft: removed from the Store 2024-11-04', Name='Microsoft.MSPaint')
pkg('retired app: 3D Viewer', 'Low', 'UPD-EOLSOFT', 'Remove app', 'positive', 'Microsoft: removed from the Store 2026-07-01', Name='Microsoft.Microsoft3DViewer')
pkg('retired app: Skype', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', 'retired 2025-05-05 (secondary reporting of the Microsoft notice)', Name='Microsoft.SkypeApp')
pkg('retired app: Cortana', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', Name='Microsoft.549981C3F5F10')
pkg('retired app: Mail and Calendar, name in its real lower case', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', 'INFERENCE: ended 2024-12-31', Name='microsoft.windowscommunicationsapps')
pkg('retired app: Maps, 3D Builder, Mixed Reality Portal', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', Name='Microsoft.WindowsMaps')
pkg('retired app: 3D Builder', 'Medium', 'UPD-EOLSOFT', 'Remove app', 'positive', Name='Microsoft.3DBuilder')
# Low since 1.35.0 (R-534): updates went on through November 2026 (Deprecated features, Microsoft Learn), so they ended
# less than a year ago.
pkg('retired app: Mixed Reality Portal', 'Low', 'UPD-EOLSOFT', 'Remove app', 'positive', Name='Microsoft.MixedReality.Portal')
pkg('remote access tool from the Store', 'Medium', 'RA-RMM', 'Remove app', 'positive', Name='AnyDeskSoftwareGmbH.AnyDesk', Publisher='CN=AnyDesk Software GmbH, O=AnyDesk Software GmbH, C=DE')
pkg('sideloaded and retired at once', 'Medium', 'EXEC-STOREAPPS, UPD-EOLSOFT', 'Remove app', 'variation', Name='Microsoft.SkypeApp', SignatureKind='Developer', Publisher=RANDO)
pkg('sideloaded, publisher name with a comma in quotes', 'Low', 'EXEC-STOREAPPS', 'Remove app', 'variation', Name='Rando.Tools', SignatureKind='Developer', Publisher='CN="Rando, Inc.", O="Rando, Inc.", C=US')
pkg('a Store app', '', '', 'Remove app', 'negative', Name='Microsoft.WindowsCalculator')
pkg('a part of Windows', '', '', '', 'negative', Name='Microsoft.Windows.ShellExperienceHost', SignatureKind='System', NonRemovable=True)
pkg('a system app Windows does not mark as fixed', '', '', '', 'negative', Name='Microsoft.Windows.Search', SignatureKind='System')
pkg('a Store app marked as not removable', '', '', '', 'negative', Name='Microsoft.WindowsStore', NonRemovable=True)
pkg('sideloaded by Microsoft (the Teams installer)', '', '', 'Remove app', 'negative', Name='MSTeams', SignatureKind='Developer')
pkg('an app of the organisation', '', '', 'Remove app', 'negative', Name='Contoso.LineOfBusiness', SignatureKind='Enterprise', Publisher='CN=Contoso Ltd, O=Contoso Ltd, C=GB')
pkg('the current Paint, whose name is close to Paint 3D', '', '', 'Remove app', 'negative', Name='Microsoft.Paint')
pkg('a framework package', None, '', '', 'negative', Name='Microsoft.VCLibs.140.00', IsFramework=True)
pkg('a resource package', None, '', '', 'negative', Name='Microsoft.LanguageExperiencePackde-DE', IsResourcePackage=True)
pkg('booleans that arrive as text', '', '', '', 'variation', Name='Microsoft.Windows.ShellExperienceHost', SignatureKind='System', NonRemovable='True', IsFramework='False')
pkg('organisation text inside another field of the publisher', 'Low', 'EXEC-STOREAPPS', 'Remove app', 'variation', Name='Evil.App', SignatureKind='Developer', Publisher='CN=O=Microsoft Corporation, O=Evil Ltd, C=US')
pkg('sideloaded with a certificate that names Microsoft', '', '', 'Remove app', 'gap', 'a certificate that chains to a root someone added to this PC can carry any name',
    Name='Evil.App2', SignatureKind='Developer', Publisher='CN=Microsoft Corporation, O=Microsoft Corporation, C=US')


def judge_program(c, opts=None):
    f = eol_finding('program', c['name'], TODAY, opts)
    got = f['Severity'] if f else ''
    return [] if got == c['sev'] else ['program %r is %r, the label says %r' % (c['name'], got or 'not reported', c['sev'] or 'not reported')]


def judge_package(c, opts=None):
    it = store_app_item(c['pkg'], TODAY, opts)
    if c['sev'] is None:
        return [] if it is None else ['package %r is listed, the label says it is not' % c['label']]
    if it is None:
        return ['package %r is not listed' % c['label']]
    out = []
    want_sev = c['sev'] or 'Info'
    if it['Severity'] != want_sev:
        out.append('package %r is %s, the label says %s' % (c['label'], it['Severity'], want_sev))
    if it['FindingText'] != c['findings']:
        out.append('package %r is reported under %r, the label says %r' % (c['label'], it['FindingText'], c['findings']))
    if it['ActionText'] != c['action']:
        out.append('package %r offers %r, the label says %r' % (c['label'], it['ActionText'], c['action']))
    return out


def run(opts=None):
    bad = []
    for c in PROGRAMS:
        bad += judge_program(c, opts)
    for c in PACKAGES:
        bad += judge_package(c, opts)
    return bad


# ------------------------------------------------------------------ the Windows release table
def release_rows():
    src = (ROOT / 'src' / '05_data.ps1').read_text(encoding='utf-8')
    block = re.search(r'\$script:PlReleaseTable = @\((.*?)\n\)', src, re.S).group(1)
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if not line.startswith('@{'):
            continue
        row = {}
        for m in re.finditer(r"(\w+) = (?:'([^']*)'|(\d+)|\$(true|false))", line):
            row[m.group(1)] = m.group(4) == 'true' if m.group(4) else m.group(2) if m.group(3) is None else int(m.group(3))
        rows.append(row)
    return rows


def check_releases():
    rows = release_rows()
    if len(rows) < 20:
        problem('T5', 'the release table has %d rows; every Windows 10 and 11 release is expected' % len(rows))
    builds = [r.get('Build') for r in rows]
    if len(set(builds)) != len(builds):
        problem('T5', 'a build is listed twice')

    def day(r, col):
        v = r.get(col, '')
        if not v:
            return None
        try:
            return datetime.date.fromisoformat(v)
        except ValueError:
            problem('T5', 'build %s: %s is %r, not a date' % (r.get('Build'), col, v))
            return None
    for r in rows:
        for need in ('Build', 'Name', 'HomePro', 'EntEdu', 'Ltsc'):
            if need not in r:
                problem('T5', 'build %s has no %s' % (r.get('Build'), need))
        hp, ee, lt, iot = day(r, 'HomePro'), day(r, 'EntEdu'), day(r, 'Ltsc'), day(r, 'IotLtsc')
        if hp is None or ee is None:
            problem('T5', 'build %s needs both a Home/Pro and an Enterprise/Education date' % r.get('Build'))
            continue
        if ee < hp:
            problem('T5', 'build %s: Enterprise ends before Home and Pro' % r.get('Build'))
        if lt and lt < ee:
            problem('T5', 'build %s: LTSC ends before Enterprise' % r.get('Build'))
        if iot and (not lt or iot < lt):
            problem('T5', 'build %s: the IoT LTSC date needs an LTSC date that is not later' % r.get('Build'))
        if hp.weekday() != 1 or ee.weekday() != 1:
            problem('T5', 'build %s: servicing ends on a Tuesday (%s, %s)' % (r.get('Build'), hp, ee))
        # Extended Security Updates: the dates follow the servicing they extend, and a revision that marks ESU
        # updates needs the program it belongs to.
        known = {'Build', 'Name', 'HomePro', 'EntEdu', 'Ltsc', 'IotLtsc', 'EsuEnd', 'EsuConsumerEnd', 'EsuYears',
                 'EsuAfterUbr', 'LtscEsuEnd', 'LtscEsuYears', 'LtscEsuAfterUbr', 'LtscEsuIot'}
        for k in sorted(set(r) - known):
            problem('T5', 'build %s: unknown column %s' % (r.get('Build'), k))
        esu, cons, lesu = day(r, 'EsuEnd'), day(r, 'EsuConsumerEnd'), day(r, 'LtscEsuEnd')
        for col, d in (('EsuEnd', esu), ('EsuConsumerEnd', cons), ('LtscEsuEnd', lesu)):
            if d and d.weekday() != 1:
                problem('T5', 'build %s: %s is not a Tuesday (%s)' % (r.get('Build'), col, d))
        if esu and esu <= max(hp, ee):
            problem('T5', 'build %s: ESU ends before the servicing it extends' % r.get('Build'))
        if cons and (not esu or cons > esu or cons <= hp):
            problem('T5', 'build %s: consumer ESU needs an ESU end that is not earlier, and has to follow Home and Pro' % r.get('Build'))
        if lesu and (not lt or lesu <= lt):
            problem('T5', 'build %s: LTSC ESU needs an LTSC date that is earlier' % r.get('Build'))
        # The commercial years of each program: the GA editions, and LTSC.
        for col, end, last in (('EsuYears', max(hp, ee), esu), ('LtscEsuYears', lt, lesu)):
            years = [x for x in (r.get(col) or '').split(',') if x]
            if not years:
                continue
            try:
                ys = [datetime.date.fromisoformat(x) for x in years]
            except ValueError:
                problem('T5', 'build %s: %s %r are not dates' % (r.get('Build'), col, r.get(col)))
                continue
            if ys != sorted(ys) or ys[-1] != last or not end or ys[0] <= end or any(y.weekday() != 1 for y in ys):
                problem('T5', 'build %s: %s must be Tuesdays in order after servicing ends, the last one the end of the program' % (r.get('Build'), col))
        if 'LtscEsuIot' in r and (not lesu or not isinstance(r['LtscEsuIot'], bool)):
            problem('T5', 'build %s: LtscEsuIot needs LtscEsuEnd and $true or $false' % r.get('Build'))
        if 'EsuAfterUbr' in r and (not esu or not isinstance(r['EsuAfterUbr'], int)):
            problem('T5', 'build %s: EsuAfterUbr needs EsuEnd and a number' % r.get('Build'))
        if 'LtscEsuAfterUbr' in r and (not lesu or not isinstance(r['LtscEsuAfterUbr'], int)):
            problem('T5', 'build %s: LtscEsuAfterUbr needs LtscEsuEnd and a number' % r.get('Build'))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--corpus', action='store_true')
    args = ap.parse_args()

    for b in run():
        problem('T1', b)
    reported = set()
    for c in PROGRAMS:
        f = eol_finding('program', c['name'])
        if f:
            reported.add(f['Id'])
    for c in PACKAGES:
        f = eol_finding('appx', c['pkg']['Name'])
        if f:
            reported.add(f['Id'])
    for e in EOL:
        if e['id'] not in reported:
            problem('T2', 'no case reports the end-of-support rule ' + e['id'])
    for c in PACKAGES:
        it = store_app_item(c['pkg'])
        if it and it['ActionText'] and (c['pkg']['SignatureKind'] == 'System' or to_bool(c['pkg']['NonRemovable'])):
            problem('T3', 'package %r offers removal although Windows does not allow it' % c['label'])
    variants = [('V1 the end date is not looked at', {'ignore_date': True}), ('V2 no line between recent and old', {'no_split': True}),
                ('V3 names matched by their beginning only', {'prefix_only': True}), ('V4 an unknown version counts as old', {'unknown_is_old': True}),
                ('V5 packages sideloaded by Microsoft are reported', {'microsoft_flagged': True}), ('V6 frameworks are listed', {'frameworks_listed': True}),
                ('V7 system apps can be removed', {'system_removable': True})]
    caught = 0
    for name, opts in variants:
        if run(opts):
            caught += 1
        else:
            problem('T4', 'wrong variant not caught by any case: ' + name)
    rows = check_releases()

    counts = {}
    for c in PROGRAMS + PACKAGES:
        counts[c['cls']] = counts.get(c['cls'], 0) + 1
    print('software: %d end-of-support rules, %d programs and %d packages in the corpus (%s); %d of %d wrong variants caught; %d Windows releases checked' % (
        len(EOL), len(PROGRAMS), len(PACKAGES), ', '.join('%d %s' % (counts[k], k) for k in ('positive', 'negative', 'variation', 'gap') if k in counts),
        caught, len(variants), len(rows)))
    if PROBLEMS:
        for p in PROBLEMS[:50]:
            print('  ' + p)
        print('soft harness: %d problem(s)' % len(PROBLEMS))
        return 1
    if args.corpus:
        doc = {'about': 'Written by tests/soft_harness.py --corpus. The verdict of every case was labelled by hand; the Python port agrees with the labels. '
                        'tests/Software.Tests.ps1 replays the cases against Get-PlEolFinding and New-PlStoreAppItem, judged by the day given here.',
               'today': TODAY.isoformat(),
               'programs': [{'name': c['name'], 'cls': c['cls'], 'severity': c['sev'], 'why': (eol_finding('program', c['name']) or {}).get('Why', '')} for c in PROGRAMS],
               'packages': [{'label': c['label'], 'cls': c['cls'], 'pkg': c['pkg'], 'listed': c['sev'] is not None,
                             'item': ({k: v for k, v in store_app_item(c['pkg']).items()} if c['sev'] is not None else None)} for c in PACKAGES]}
        text = json.dumps(doc, indent=1, ensure_ascii=True) + '\n'
        (HERE / 'soft_corpus.json').write_bytes(text.encode('ascii'))
        print('wrote soft_corpus.json: %d cases, %d bytes' % (len(PROGRAMS) + len(PACKAGES), len(text)))
    print('soft harness: 0 problems')
    return 0


if __name__ == '__main__':
    sys.exit(main())
