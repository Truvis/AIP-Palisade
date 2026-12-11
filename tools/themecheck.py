#!/usr/bin/env python3
"""
The named colours of Palisade's themes, checked before a window is ever drawn. No PowerShell needed.

The colours live in one table, $script:PlThemeTable in src/05_data.ps1: a name, its colour in each theme of
$script:PlThemeNames (Classic, Light, Graphite and the others, in that order), and the Windows system colour used for
it under a Windows contrast theme. The windows refer to a colour by
name ({DynamicResource Pl.<name>}). This tool holds the table to four rules.

Rules:
  T1  the table is well formed: every row has a name, a value per theme and a system colour, names are unique, a colour is #RRGGBB (or
      #AARRGGBB for the names listed as tints), and no row is there twice
  T2  the system colour of every row exists: SystemColors.<Name>Brush is a member of WPF (tools/wpf_api.json), or the
      value is Transparent
  T3  contrast, by the WCAG 2.2 formula and without rounding: every pair of names that carries text reaches 4.5 to 1,
      every pair that carries large text, an icon or the outline of a control reaches 3 to 1. Every theme but
      Classic must meet every pair. Classic keeps the colours of 1.7.0 as the fallback and is reported, not enforced
  T4  every name the script uses (Pl.<name> in the XAML and in code) is in the table, and every name in the table
      is used

    python3 tools/themecheck.py                 # check src/*.ps1, exit 1 on any finding
    python3 tools/themecheck.py --selftest      # every rule must catch its seeded defect and pass the clean twin
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The themes of the self-test tables. The real ones are read from $script:PlThemeNames (read_themes).
THEMES = ('Classic', 'Light', 'Graphite')
ENFORCED = ('Light', 'Graphite')
TINTS = {'Hover', 'Pressed'}
# A name as the script writes it: Pl.Win in XAML or in a string, but not $script:Pl.DataDir (the engine state).
USED_RE = re.compile(r'(?<![\w:$.])Pl\.([A-Z][A-Za-z0-9]*)')
# The focus ring is drawn in two colours, one inside the other, so that one of them stands out on any background.
RING = ('Focus', 'FocusEdge')
# Names only Palisade's own templates draw with; Classic uses the Windows controls and is not measured on them.
OWN_ONLY = {'Thumb', 'Focus', 'FocusEdge', 'CloseBg', 'CloseFg', 'Hover', 'Pressed'}
# (what it is, foreground name or names (the best one counts), background name, the ratio it has to reach)
PAIRS = [
    ('text on a list row', 'Text', 'Surface', 4.5), ('text on every second row', 'Text', 'Alt', 4.5), ('text on the window', 'Text', 'Win', 4.5),
    ('text on the status bar and on a column header', 'Text', 'Bar', 4.5), ('text on a card', 'Text', 'Card', 4.5),
    ('muted text on the window', 'Muted', 'Win', 4.5), ('muted text on a list row or a tab page', 'Muted', 'Surface', 4.5), ('muted text on every second row', 'Muted', 'Alt', 4.5),
    ('muted text on a card', 'Muted', 'Card', 4.5),
    ('header text', 'HeaderFg', 'Header', 4.5), ('the wordmark on the header (20 px bold)', 'Brand', 'Header', 3.0),
    ('the wordmark in About (20 px bold)', 'Mark', 'Win', 3.0),
    ('the Scan button label', 'PrimaryFg', 'PrimaryBg', 4.5), ('a button label', 'BtnFg', 'BtnBg', 4.5),
    ('a button outline on the window', 'BtnBorder', 'Win', 3.0), ('a text box outline on a list', 'BtnBorder', 'Surface', 3.0),
    ('tab icons on the window', 'Accent', 'Win', 3.0), ('tab icons on the selected tab', 'Accent', 'Surface', 3.0),
    ('Fail on a list row', 'Fail', 'Surface', 4.5), ('Fail on every second row', 'Fail', 'Alt', 4.5),
    ('High on a list row', 'High', 'Surface', 4.5), ('High on every second row', 'High', 'Alt', 4.5),
    ('Warn on a list row', 'Warn', 'Surface', 4.5), ('Warn on every second row', 'Warn', 'Alt', 4.5),
    ('Pass on a list row', 'Pass', 'Surface', 4.5), ('Pass on every second row', 'Pass', 'Alt', 4.5),
    ('N/A on a list row', 'NA', 'Surface', 4.5), ('N/A on every second row', 'NA', 'Alt', 4.5),
    ('NeedsAdmin on a list row', 'NeedsAdmin', 'Surface', 4.5), ('NeedsAdmin on every second row', 'NeedsAdmin', 'Alt', 4.5),
    ('Error on a list row', 'Error', 'Surface', 4.5), ('Error on every second row', 'Error', 'Alt', 4.5),
    ('Info on a list row', 'Info', 'Surface', 4.5), ('Info on every second row', 'Info', 'Alt', 4.5),
    ('a selected row', 'SelFg', 'Sel', 4.5),
    ('text on an untrusted row', 'Text', 'Untrusted', 4.5), ('Fail on an untrusted row', 'Fail', 'Untrusted', 4.5), ('Warn on an untrusted row', 'Warn', 'Untrusted', 4.5),
    ('an unticked change on an untrusted row', 'NA', 'Untrusted', 4.5),
    ('the focus ring on a list', RING, 'Surface', 3.0), ('the focus ring on every second row', RING, 'Alt', 3.0), ('the focus ring on the window', RING, 'Win', 3.0),
    ('the focus ring on the header', RING, 'Header', 3.0), ('the focus ring on the status bar', RING, 'Bar', 3.0), ('the focus ring on a card', RING, 'Card', 3.0),
    ('the focus border of a selected cell', 'Focus', 'Sel', 3.0), ('the two colours of the focus ring', 'Focus', 'FocusEdge', 3.0),
    ('the scroll thumb on a list', 'Thumb', 'Surface', 3.0), ('the scroll thumb on every second row', 'Thumb', 'Alt', 3.0),
    ('the grip of a splitter on a tab page', 'Split', 'Surface', 3.0),
    ('the fill of the progress bar', 'PrimaryBg', 'Surface', 3.0), ('the tick of a check box', 'BtnFg', 'BtnBg', 3.0),
    ('the Close button of the title bar under the pointer', 'CloseFg', 'CloseBg', 3.0), ('the title bar buttons', 'HeaderFg', 'Header', 3.0),
]

FINDINGS = []
NOTES = []


def find(rule, msg):
    FINDINGS.append((rule, msg))


def lum(color):
    h = color.lstrip('#')[-6:]
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def ratio(a, b):
    la, lb = lum(a), lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def read_themes(data_src):
    """The theme names of $script:PlThemeNames in order, without Contrast (its column holds system colours)."""
    m = re.search(r"\$script:PlThemeNames = @\(([^)]*)\)", data_src)
    if not m:
        return None
    names = re.findall(r"'([A-Za-z]+)'", m.group(1))
    if not names or names[-1] != 'Contrast':
        return None
    return tuple(names[:-1])


def read_table(data_src):
    m = re.search(r'\$script:PlThemeTable = @\((.*?)\n\)', data_src, re.S)
    if not m:
        return None
    return re.findall(r"^\s*'([^']*)'\s*$", m.group(1), re.M)


def check(rows, system_names, used, pairs=PAIRS, enforced=ENFORCED, themes=THEMES):
    """rows: the table lines; system_names: SystemColors members; used: Pl.<Name> names the script refers to (or None);
    themes: the theme of each colour column, in order; enforced: those that must meet every pair."""
    table = {}
    want_fields = len(themes) + 2
    for line in rows:
        parts = line.split('|')
        if len(parts) != want_fields:
            find('T1', 'the row %r has %d fields, not %d' % (line, len(parts), want_fields))
            continue
        name = parts[0]
        if not re.match(r'^[A-Z][A-Za-z0-9]*$', name):
            find('T1', 'the name %r is not a plain name' % name)
        if name in table:
            find('T1', 'the name %s is in the table twice' % name)
        for theme, value in zip(themes, parts[1:1 + len(themes)]):
            want = r'^#[0-9A-Fa-f]{8}$' if name in TINTS else r'^#[0-9A-Fa-f]{6}$'
            if not re.match(want, value):
                find('T1', '%s in %s is %r, which is not %s' % (name, theme, value, '#AARRGGBB' if name in TINTS else '#RRGGBB'))
        sysname = parts[-1]
        if sysname != 'Transparent' and sysname + 'Brush' not in system_names:
            find('T2', '%s names the system colour %s, and WPF has no SystemColors.%sBrush' % (name, sysname, sysname))
        table[name] = dict(zip(themes, parts[1:1 + len(themes)]))
    counted = 0
    for theme in themes:
        missed = []
        for what, fgs, bg, need in pairs:
            fgs = (fgs,) if isinstance(fgs, str) else tuple(fgs)
            lacking = [n for n in fgs + (bg,) if n not in table]
            if lacking:
                if theme == themes[0]:
                    find('T3', 'the pair "%s" names %s, which is not in the table' % (what, lacking[0]))
                continue
            if theme not in enforced and OWN_ONLY & set(fgs + (bg,)):
                continue
            b = table[bg].get(theme, '')
            cands = [table[n].get(theme, '') for n in fgs]
            if not re.match(r'^#[0-9A-Fa-f]{6}$', b) or not all(re.match(r'^#[0-9A-Fa-f]{6}$', a) for a in cands):
                continue
            counted += 1
            r, a = max((ratio(a, b), a) for a in cands)
            if r < need:
                missed.append('%s (%s on %s) is %.2f, below %.1f' % (what, a, b, int(r * 100) / 100.0, need))
        if theme in enforced:
            for m in missed:
                find('T3', '%s: %s' % (theme, m))
        elif missed:
            NOTES.append('%s keeps the colours of 1.7.0 and is not enforced: %d pair(s) below their target (%s)' % (theme, len(missed), '; '.join(missed)))
    if used is not None:
        for name in sorted(set(used) - set(table)):
            find('T4', 'the script uses Pl.%s, which is not in the table: it would show nothing, without an error' % name)
        for name in sorted(set(table) - set(used)):
            find('T4', '%s is in the table and nothing uses it' % name)
    return len(table), counted


def sources():
    data = (ROOT / 'src' / '05_data.ps1').read_text(encoding='ascii')
    text = '\n'.join(p.read_text(encoding='ascii') for p in sorted((ROOT / 'src').glob('*.ps1')))
    used = set(USED_RE.findall(text))
    api = json.loads((ROOT / 'tools' / 'wpf_api.json').read_text(encoding='ascii'))['types']
    sc = api['System.Windows.SystemColors'].get('sp') or {}
    return read_themes(data), read_table(data), set(sc), used


# ---------------------------------------------------------------- seeded defects

GOOD = ['Win|#F4F4F4|#F3F3F2|#1E1F22|Window', 'Text|#000000|#1A1A1A|#E8E9EB|WindowText', 'Hover|#00000000|#14000000|#1FFFFFFF|Transparent']
SYS = {'WindowBrush', 'WindowTextBrush'}
P1 = [('text on the window', 'Text', 'Win', 4.5)]
SEEDS = [
    ('T1', 'a row with a field missing', dict(rows=GOOD[:1] + ['Text|#000000|#1A1A1A|WindowText'] + GOOD[2:])),
    ('T1', 'a colour that is not a colour', dict(rows=[GOOD[0], 'Text|#000000|#1A1A1G|#E8E9EB|WindowText', GOOD[2]])),
    ('T1', 'a name that is there twice', dict(rows=GOOD + [GOOD[1]])),
    ('T1', 'a tint without its alpha', dict(rows=GOOD[:2] + ['Hover|#000000|#140000|#1FFFFF|Transparent'])),
    ('T2', 'a system colour WPF does not have', dict(rows=[GOOD[0].replace('|Window', '|Windw')] + GOOD[1:])),
    ('T3', 'text too pale for its background in Light', dict(rows=[GOOD[0], 'Text|#000000|#9A9A9A|#E8E9EB|WindowText', GOOD[2]])),
    ('T3', 'text too dark for its background in Graphite', dict(rows=[GOOD[0], 'Text|#000000|#1A1A1A|#55575C|WindowText', GOOD[2]])),
    ('T3', 'a ratio a hair under its target', dict(rows=['Win|#F4F4F4|#FFFFFF|#1E1F22|Window', 'Text|#000000|#767777|#E8E9EB|WindowText', GOOD[2]])),
    ('T3', 'a pair that names a colour the table lacks', dict(pairs=[('text on a card', 'Text', 'Card', 4.5)])),
    ('T3', 'a two-colour ring of which neither colour stands out', dict(rows=['Win|#F4F4F4|#808080|#1E1F22|Window', 'Text|#000000|#8A8A8A|#E8E9EB|WindowText', 'Hover|#00000000|#14000000|#1FFFFFFF|Transparent',
                                                                              'Edge|#FFFFFF|#777777|#1A1A1A|Window'], pairs=[('a ring', ('Text', 'Edge'), 'Win', 3.0)], used={'Win', 'Text', 'Hover', 'Edge'})),
    ('T4', 'a name the script uses that is not in the table', dict(used={'Win', 'Text', 'Hover', 'Txet'})),
    ('T4', 'a name in the table that nothing uses', dict(used={'Win', 'Text'})),
    ('T1', 'a theme in the list whose column a row lacks', dict(themes=('Classic', 'Light', 'Graphite', 'Sand'), enforced=('Light', 'Graphite', 'Sand'))),
    ('T3', 'a fourth theme with text too pale', dict(rows=['Win|#F4F4F4|#F3F3F2|#1E1F22|#FFFFFF|Window', 'Text|#000000|#1A1A1A|#E8E9EB|#AAAAAA|WindowText',
                                                            'Hover|#00000000|#14000000|#1FFFFFFF|#14000000|Transparent'],
                                                      themes=('Classic', 'Light', 'Graphite', 'Sand'), enforced=('Light', 'Graphite', 'Sand'))),
]


def run_seed(rows=GOOD, pairs=P1, used=None, themes=THEMES, enforced=ENFORCED):
    del FINDINGS[:]
    del NOTES[:]
    check(rows, SYS, {'Win', 'Text', 'Hover'} if used is None else used, pairs, enforced, themes)
    return list(FINDINGS)


def selftest():
    bad = 0
    clean = run_seed()
    if clean:
        print('themecheck selftest: the clean table is reported: %s' % clean[0][1])
        bad += 1
    # Of two ring colours the better one counts: black fails on a dark background, white passes there.
    ring = run_seed(rows=GOOD + ['Edge|#FFFFFF|#FFFFFF|#1A1A1A|Window', 'Dark|#000000|#202020|#101010|Window'], pairs=[('a ring', ('Text', 'Edge'), 'Dark', 3.0)], used={'Win', 'Text', 'Hover', 'Edge', 'Dark'})
    if ring:
        print('themecheck selftest: a ring with one colour that stands out is reported: %s' % ring[0][1])
        bad += 1
    # #767676 on white is 4.54 to 1 and passes; #767777 is 4.49 and must not be rounded up.
    if not (ratio('#767676', '#FFFFFF') >= 4.5 > ratio('#777777', '#FFFFFF')) or abs(ratio('#000000', '#FFFFFF') - 21.0) > 1e-9:
        print('themecheck selftest: the contrast formula is off')
        bad += 1
    for rule, what, change in SEEDS:
        if not any(f[0] == rule for f in run_seed(**change)):
            print('themecheck selftest: %s NOT caught: %s' % (rule, what))
            bad += 1
    del FINDINGS[:]
    del NOTES[:]
    if bad:
        return False
    rules = sorted({s[0] for s in SEEDS})
    print('themecheck selftest: %d seeded defects over %d rules (%s), each caught, and the clean table passed' % (len(SEEDS), len(rules), ', '.join(rules)))
    return True


def main():
    if not selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    themes, rows, system_names, used = sources()
    if themes is None:
        print('T1 the list $script:PlThemeNames was not found in src/05_data.ps1, or Contrast is not its last name')
        return 1
    if rows is None:
        print('T1 the table $script:PlThemeTable was not found in src/05_data.ps1')
        return 1
    enforced = tuple(t for t in themes if t != 'Classic')
    names, counted = check(rows, system_names, used, PAIRS, enforced, themes)
    for rule, msg in FINDINGS:
        print('%s %s' % (rule, msg))
    for n in NOTES:
        print('note: ' + n)
    print('themecheck: %d named colours in %d themes and a system colour each, %d contrast pairs (%d measurements; %s must meet every one); %d finding(s)'
          % (names, len(themes), len(PAIRS), counted, ', '.join(enforced), len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
