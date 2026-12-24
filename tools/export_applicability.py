#!/usr/bin/env python3
"""
Writes docs/WINDOWS10-APPLICABILITY.md and docs/WINDOWS11-APPLICABILITY.md (1.24.0) from gen/catalog.json: which
checks do not apply on which release and edition of Windows 10 and of Windows 11, and which depend on what is
installed or how the PC is managed. On a PC, such a check shows
N/A, greyed, with the reason (Test-PlApplies in src/40_eval.ps1); this is the same decision, made for every
release and edition at once.

    python tools/export_applicability.py
"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = re.search(r"\$script:PlVersion = '([^']+)'", (ROOT / 'src' / '00_header.ps1').read_text()).group(1)

# The releases Palisade runs on (1507 and 1511 lack PowerShell 5.1), and the editions each has. LTSC: the
# long-term servicing releases (LTSB 2016, LTSC 2019, LTSC 2021).
RELEASES = [
    (14393, '1607', True), (15063, '1703', False), (16299, '1709', False), (17134, '1803', False),
    (17763, '1809', True), (18362, '1903', False), (18363, '1909', False), (19041, '2004', False),
    (19042, '20H2', False), (19043, '21H1', False), (19044, '21H2', True), (19045, '22H2', False),
]
# Windows 11: each release with a build of its own, and the one LTSC (Enterprise LTSC 2024 and IoT Enterprise LTSC
# 2024, both 24H2). 26H1 (28000) is left out: it ships only on new devices with particular processors and is not
# offered as an update. Windows 11 SE counts as Pro (Get-PlEditionFamily) and has had no feature update after 24H2.
RELEASES11 = [
    (22000, '21H2', False), (22621, '22H2', False), (22631, '23H2', False), (26100, '24H2', True),
    (26200, '25H2', False), (26300, '26H2', False),
]
FAMILIES = ['Home', 'Pro', 'Enterprise', 'Education', 'LTSC']
NAMES = {14393: 'Windows 10 1607', 15063: 'Windows 10 1703', 16299: 'Windows 10 1709', 17134: 'Windows 10 1803',
         17763: 'Windows 10 1809', 18362: 'Windows 10 1903', 18363: 'Windows 10 1909', 19041: 'Windows 10 2004',
         19042: 'Windows 10 20H2', 19043: 'Windows 10 21H1', 19044: 'Windows 10 21H2', 19045: 'Windows 10 22H2',
         22000: 'Windows 11 21H2', 22621: 'Windows 11 22H2', 22631: 'Windows 11 23H2', 26100: 'Windows 11 24H2',
         26200: 'Windows 11 25H2', 26300: 'Windows 11 26H2', 28000: 'Windows 11 26H1'}


def cell(t):
    return str(t if t is not None else '').replace('|', '\\|').replace('\n', ' ')


def on_windows10(a):
    """The conditions on the release as Windows 10 reads them: those of win10 where a check has some (1.36.0)."""
    return a['win10'] if a.get('win10') else a


def release_ok(a, build):
    """Whether the release conditions let the check apply on this build at its newest revision."""
    if build < 22000:
        a = on_windows10(a)
    if a.get('minBuild') is not None and build < a['minBuild']:
        return False
    if a.get('maxBuild') is not None and build > a['maxBuild']:
        return False
    mu = a.get('minUpdate')
    if mu:
        listed = {e['build'] for e in mu['builds']}
        if build not in listed and build < max(listed):
            return False
    return True


def edition_ok(a, fam):
    fams = a.get('families') or []
    if fams and fam not in fams:
        return False
    return fam not in (a.get('notFamilies') or [])


def when_not(a):
    """When the check shows N/A on a PC of a release and edition it is for: the reason, as the PC says it."""
    out = []
    if a.get('domainJoined'):
        out.append('Not joined to a domain.')
    if a.get('joined'):
        out.append('Joined neither to a domain nor to Microsoft Entra ID.')
    if a.get('managed'):
        out.append('Not joined to a domain or Entra ID, and not enrolled in MDM: the program ignores the policy.')
    if a.get('service') and not a.get('requiresFn'):
        t = a.get('requiresText') or 'The %s service is not installed on this PC.' % a['service']
        # A risk that is not installed passes instead (serviceAbsent): said so, as the column is about N/A.
        out.append(('Pass, not N/A: ' + t) if a.get('serviceAbsent') == 'Pass' else t)
    if a.get('requiresFn'):
        t = a.get('requiresText', '')
        out.append(('Pass, not N/A: ' + t) if a.get('requiresAbsent') == 'Pass' else t)
    return out


def release_text(a, lo=0, hi=21999, os_name='Windows 10'):
    parts = []
    if a.get('minBuild') is not None:
        parts.append('from %s (%d)' % (NAMES.get(a['minBuild'], 'build %d' % a['minBuild']), a['minBuild']))
    if a.get('minUbr') is not None:
        parts.append('revision %d or later' % a['minUbr'])
    if a.get('maxBuild') is not None:
        parts.append('up to build %d' % a['maxBuild'])
    if a.get('minUpdate'):
        mu = a['minUpdate']
        w10 = ['%d.%d' % (e['build'], e['ubr']) for e in mu['builds'] if lo <= e['build'] <= hi]
        parts.append('with the update of %s (%s)' % (mu['date'], ', '.join(w10) or 'no %s release' % os_name))
    if a.get('policy'):
        parts.append('where %s of the PC has the policy (%s); 22H2 at revision 6466 does not' % (a['policy']['file'], a['policy']['name']))
    return ', '.join(parts)


def edition_and_installed(checks):
    """The sections on editions and on what is installed, the same for Windows 10 and Windows 11."""
    md = ['', '## Checks that depend on the edition', '',
          'Generated baseline checks (MSB-) are left out of Home as a group: the Microsoft Security Baseline is '
          'made for managed Pro, Enterprise and Education PCs (%d checks).' % sum(
              1 for c in checks if c['id'].startswith('MSB-') and (c.get('applies') or {}).get('notFamilies') == ['Home'] and not (c.get('applies') or {}).get('families')),
          '', '| Check | Title | Editions |', '|---|---|---|']
    for c in checks:
        a = c.get('applies') or {}
        if a.get('families'):
            md.append('| %s | %s | %s only |' % (c['id'], cell(c['title']), ', '.join(a['families'])))
        elif a.get('notFamilies') and not c['id'].startswith('MSB-'):
            md.append('| %s | %s | not %s |' % (c['id'], cell(c['title']), ', '.join(a['notFamilies'])))

    risky = sorted({c['id'] for c in checks for t in (c.get('targets') or [])
                    if t.get('kind') in ('Service', 'Feature') and t.get('absentOk')
                    and 'Disabled' in str(t.get('rec')) and not (c.get('applies') or {}).get('service')})
    gone = sorted(c['id'] for c in checks if (c.get('applies') or {}).get('requiresAbsent') == 'Pass')
    md += ['', '## Checks that depend on what is installed or how the PC is managed', '',
           'A check that switches off something that is a risk in itself passes when it is not installed: nothing on '
           'the PC is in the state the check warns of, and the row says "(not installed)". These are %s, '
           'MSB-10621 (the SMB 1.0 client driver), and %s. Anything else a check needs and the PC does not have makes it '
           'N/A, so an audit does not count it as compliant. Neither is ever hardened: nothing is written.' % (', '.join(risky), ', '.join(gone) or 'none other'), '',
           '| Check | Title | N/A when |', '|---|---|---|']
    for c in checks:
        w = when_not(c.get('applies') or {})
        if w:
            md.append('| %s | %s | %s |' % (c['id'], cell(c['title']), cell(' '.join(w))))
    nd = sum(1 for c in checks if (c.get('applies') or {}).get('defender'))
    nf = sum(1 for c in checks if (c.get('applies') or {}).get('windowsFirewall'))
    md += ['', '%d checks need Microsoft Defender Antivirus active, and show N/A when another antivirus is primary '
           'or the setting is not in the Defender platform of the PC. %d need Windows Defender Firewall in use.' % (nd, nf)]
    return md


def count_table(checks, releases):
    md = ['| Release | Build | ' + ' | '.join(FAMILIES) + ' |', '|---|---|' + '---|' * len(FAMILIES)]
    for build, rel, ltsc in releases:
        row = []
        for fam in FAMILIES:
            if fam == 'LTSC' and not ltsc:
                row.append('-')
                continue
            n = 0
            for c in checks:
                a = c.get('applies') or {}
                if not release_ok(a, build) or not edition_ok(a, fam):
                    continue
                if a.get('domainJoined') or a.get('joined') or a.get('managed'):
                    continue
                n += 1
            row.append(str(n))
        md.append('| %s | %d | %s |' % (rel, build, ' | '.join(row)))
    return md


def windows10(checks):
    w10max = 19045
    md = ['# Which checks apply on which Windows 10', '',
          'Palisade %s, %d checks. Generated by `tools/export_applicability.py` from the catalog; do not edit by hand. '
          'Windows 11: `docs/WINDOWS11-APPLICABILITY.md`.' % (VERSION, len(checks)), '',
          'A check that does not apply to a PC is not judged there: it shows N/A, greyed, and its reason names what is '
          'missing: the release, the edition, a program or service, or how the PC is managed. It cannot be hardened '
          'or ticked, a profile leaves it out, and the posture score does not count it. Palisade runs on Windows 10 '
          '1607 and later (1507 and 1511 have no PowerShell 5.1).', '']

    # Count per release and edition: what applies on an unmanaged PC with Defender and the firewall in use and
    # every program present.
    md += ['## Checks that apply, by release and edition', '',
           'On a PC that is not joined to a domain, uses Microsoft Defender and Windows Defender Firewall, and has '
           'every program the checks name. A dash: no such edition of that release.', '']
    md += count_table(checks, RELEASES)

    md += ['', '## Checks that depend on the Windows 10 release', '',
           'Settings that came with a later release or with a monthly update: on an older one nothing reads them. '
           'Checks for Windows 11 only (first build 22000 or later) are counted at the end, not listed.', '',
           '| Check | Title | Applies |', '|---|---|---|']
    w11 = 0
    for c in checks:
        a = on_windows10(c.get('applies') or {})
        if a.get('minBuild') is not None and a['minBuild'] > w10max:
            w11 += 1
            continue
        if not (a.get('minBuild') or a.get('maxBuild') or a.get('minUpdate') or a.get('policy')):
            continue
        if all(release_ok(a, b) for b, _, _ in RELEASES) and not a.get('policy'):
            continue
        md.append('| %s | %s | %s |' % (c['id'], cell(c['title']), release_text(a)))
    md += ['', '%d checks are for Windows 11 only and show N/A on every Windows 10.' % w11]
    md += edition_and_installed(checks)
    return md


def windows11(checks):
    md = ['# Which checks apply on which Windows 11', '',
          'Palisade %s, %d checks. Generated by `tools/export_applicability.py` from the catalog; do not edit by hand. '
          'Windows 10: `docs/WINDOWS10-APPLICABILITY.md`.' % (VERSION, len(checks)), '',
          'A check that does not apply to a PC is not judged there: it shows N/A, greyed, and its reason names what is '
          'missing: the release, the update, the edition, a program or service, or how the PC is managed. It cannot be '
          'hardened or ticked, a profile leaves it out, and the posture score does not count it. The releases are '
          'those with a build of their own: 25H2 and 26H2 are 24H2 with an enablement package, and share its monthly '
          'revisions. Windows 11 SE counts as Pro, the edition it is built on; Enterprise LTSC 2024 and IoT Enterprise '
          'LTSC 2024 count as LTSC, and IoT Enterprise as Enterprise. 26H1 (build 28000), which ships only on new '
          'devices with particular processors, is not listed; its checks are those of 26H2.', '']
    md += ['## Checks that apply, by release and edition', '',
           'At the newest revision of each release, on a PC that is not joined to a domain, uses Microsoft Defender and '
           'Windows Defender Firewall, and has every program the checks name. A dash: no such edition of that '
           'release.', '']
    md += count_table(checks, RELEASES11)

    md += ['', '## Checks that depend on the Windows 11 release', '',
           'Settings that came with a later release or with a monthly update: on an older one nothing reads them. '
           'Checks for Windows 10 only (last build 19045 or earlier) are counted at the end, not listed.', '',
           '| Check | Title | Applies |', '|---|---|---|']
    w10 = 0
    for c in checks:
        a = c.get('applies') or {}
        if a.get('maxBuild') is not None and a['maxBuild'] < 22000:
            w10 += 1
            continue
        if not (a.get('minBuild') or a.get('maxBuild') or a.get('minUpdate')):
            continue
        if all(release_ok(a, b) for b, _, _ in RELEASES11) and not (a.get('minUbr') and a.get('minBuild', 0) >= 22000):
            continue
        md.append('| %s | %s | %s |' % (c['id'], cell(c['title']), release_text(a, 22000, 29999, 'Windows 11')))
    md += ['', '%d checks are for Windows 10 only and show N/A on every Windows 11.' % w10]
    md += edition_and_installed(checks)
    return md


def main():
    cat = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))
    checks = cat['checks']
    for name, md in (('WINDOWS10-APPLICABILITY.md', windows10(checks)), ('WINDOWS11-APPLICABILITY.md', windows11(checks))):
        (ROOT / 'docs' / name).write_bytes(('\n'.join(md) + '\n').encode('utf-8'))
        print('wrote docs/' + name)


if __name__ == '__main__':
    main()
