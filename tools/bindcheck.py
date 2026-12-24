#!/usr/bin/env python3
"""
The data bindings of Palisade's lists, checked against the rows the code puts in them. No PowerShell needed.

A column of a list shows a property of its row: Binding="{Binding Severity}". WPF does not complain when the row
has no such property. The cell stays empty, a trigger of the row style never fires, and the only trace is a
line in a debug log nobody reads. tools/xamlcheck.py checks the XAML against WPF; this tool checks the other
half, the names that only mean something together with the script.

The rows of each list are objects built in one place, a [pscustomobject] literal in a function. ROWS says which:
the function, a property that tells its row literals from other objects the function builds, and how many row
literals it has (a literal that lost that property would otherwise drop out of the check unseen). A property
added to finished rows (Add-Member, Set-PlRowFields) is listed with the function that adds it.

Rules:
  D1  every Binding path in a list's columns, cell templates and row style is a property of every row literal
      of that list (or is added to the rows afterwards). A cell template or style kept in the window's
      resources and named by a column ({StaticResource key}) counts for every list that names it
  D2  the table is true: every list of the windows is in it and every list in it is in a window, every function
      it names builds exactly as many rows with the marking property as the table says, and every property it
      says is added afterwards is added by that function

    python3 tools/bindcheck.py                 # check src/*.ps1, exit 1 on any finding
    python3 tools/bindcheck.py --selftest      # every rule must catch its seeded defect and pass the clean twin
"""
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compact  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
NS_X = '{http://schemas.microsoft.com/winfx/2006/xaml}'
# Controls that show one row per item of ItemsSource.
LISTS = {'DataGrid', 'ListBox', 'ListView', 'ItemsControl', 'TreeView', 'ComboBox'}

# list -> where its rows are built. 'rows': (function, marker property, row literals); 'added': property -> function.
ROWS = {
    'GridProfiles': {'rows': [('ConvertTo-PlProfileRow', 'SourceText', 1)]},
    'GridTop': {'rows': [('New-PlResult', 'StatusRank', 1)], 'added': {'SwitchOn': 'Set-PlRowSwitch', 'SwitchCan': 'Set-PlRowSwitch', 'SwitchTip': 'Set-PlRowSwitch', 'SwitchShow': 'Set-PlRowTick', 'SwitchEdge': 'Set-PlRowTick', 'SwitchHint': 'Set-PlRowTick'}},
    'GridCats': {'rows': [('Update-PlOverview', 'Category', 1)]},
    'GridChecks': {'rows': [('New-PlResult', 'StatusRank', 1)], 'added': {'SwitchOn': 'Set-PlRowSwitch', 'SwitchCan': 'Set-PlRowSwitch', 'SwitchTip': 'Set-PlRowSwitch', 'SwitchShow': 'Set-PlRowTick', 'SwitchEdge': 'Set-PlRowTick', 'SwitchHint': 'Set-PlRowTick'}},
    'GridTargets': {'rows': [('Invoke-PlCheck', 'Location', 1)]},
    'GridToggles': {'rows': [('Update-PlToggles', 'Label', 1)], 'added': {'SwitchShow': 'Set-PlRowTick', 'SwitchEdge': 'Set-PlRowTick', 'SwitchHint': 'Set-PlRowTick'}},
    'GridInv': {'rows': [('New-PlInvItem', 'Kind', 1)]},
    'GridBatches': {'rows': [('Get-PlJournalBatches', 'Batch', 1)]},
    'GridEntries': {'rows': [('Get-PlEntryRows', 'CheckId', 1)]},
    'GridDrift': {'rows': [('Compare-PlSnapshot', 'Change', 3)]},
    'GridPlan': {'rows': [('New-PlPlanItem', 'CheckId', 1)], 'added': {'CanTick': 'New-PlReviewWindow'}},
}

FINDINGS = []
STATS = {'lists': 0, 'paths': 0, 'literals': 0, 'added': 0}


def find(rule, where, msg):
    FINDINGS.append((rule, where, msg))


# ---------------------------------------------------------------- the script side

def script_shapes(text):
    """([(function, line, keys)] for every [pscustomobject] literal, {(function, property)} added by Add-Member or
    Set-PlRowFields)."""
    tree = compact._parse(text)
    raw = text.encode('ascii')

    def txt(n):
        return raw[n.start_byte:n.end_byte].decode('ascii')

    shapes, added, functions = [], set(), set()
    stack = [(tree.root_node, '(script)')]
    while stack:
        n, fn = stack.pop()
        if n.type == 'function_statement':
            for c in n.children:
                if c.type == 'function_name':
                    fn = txt(c)
                    functions.add(fn)
        if n.type == 'hash_literal_expression':
            cast, par, hops = '', n.parent, 0
            while par is not None and hops < 6:
                if par.type == 'cast_expression':
                    cast = txt(par.children[0]).lower().replace(' ', '')
                    break
                par, hops = par.parent, hops + 1
            if cast == '[pscustomobject]':
                keys = set()
                for c in n.children:
                    if c.type == 'hash_literal_body':
                        for e in c.children:
                            if e.type == 'hash_entry':
                                keys.add(txt(e.children[0]).strip('\'"'))
                shapes.append((fn, n.start_point[0] + 1, keys))
        if n.type == 'command':
            t = txt(n)
            if re.match(r'(?i)Add-Member\b', t):
                m = re.search(r'(?i)-NotePropertyName\s+[\'"]?(\w+)', t) or re.search(r'(?i)-Name\s+[\'"]?(\w+)', t)
                if m:
                    added.add((fn, m.group(1)))
            # The window's own way to add several at once (1.34.0): -Fields @{ Name = value; ... }.
            m = re.match(r'(?is)Set-PlRowFields\b.*?-Fields\s+@\{(.*)\}\s*$', t)
            if m:
                added.update((fn, k) for k in re.findall(r'(?:^|;)\s*(\w+)\s*=', m.group(1)))
        for c in n.children:
            stack.append((c, fn))
    return shapes, added, functions


# ---------------------------------------------------------------- the XAML side

def binding_paths(value):
    """Row-relative property names in an attribute value: the first step of each {Binding ...} path."""
    out = []
    for m in re.finditer(r'\{Binding\b([^{}]*)\}', value):
        args = [a.strip() for a in m.group(1).split(',') if a.strip()]
        if any(re.match(r'(?:ElementName|RelativeSource|Source)\s*=', a) for a in args):
            continue
        path = ''
        for a in args:
            pm = re.match(r'Path\s*=\s*(.+)$', a)
            if pm:
                path = pm.group(1).strip()
            elif '=' not in a and not path:
                path = a
        path = path.strip('\'" ')
        first = re.match(r'[A-Za-z_]\w*', path)
        if first and not path.startswith(('(', '[', '.')):
            out.append(first.group(0))
    return out


def xaml_lists(xaml, window):
    """{list name: {(path, where)}} with the paths of the list's own subtree and of the styles it names."""
    doc = ET.fromstring(xaml)
    styles, based = {}, {}
    for el in doc.iter():
        if el.tag.split('}')[-1] in ('Style', 'DataTemplate') and el.attrib.get(NS_X + 'Key'):
            ps = set()
            for sub in el.iter():
                for v in sub.attrib.values():
                    ps.update(binding_paths(v))
            key = el.attrib[NS_X + 'Key']
            styles[key] = ps
            bm = re.match(r'\{StaticResource\s+(\w+)\}', el.attrib.get('BasedOn', ''))
            if bm:
                based[key] = bm.group(1)
    # A style brings the triggers of the style it is based on.
    for key in list(styles):
        seen, up = {key}, based.get(key)
        while up and up not in seen:
            styles[key] = styles[key] | styles.get(up, set())
            seen.add(up)
            up = based.get(up)
    out = {}
    for el in doc.iter():
        if el.tag.split('}')[-1] not in LISTS:
            continue
        name = el.attrib.get(NS_X + 'Name')
        paths = set()
        for sub in el.iter():
            for k, v in sub.attrib.items():
                for p in binding_paths(v):
                    paths.add((p, '%s %s' % (sub.tag.split('}')[-1], k.split('}')[-1])))
        # The list itself names its row style; a column names a cell template or a cell style.
        for sub in el.iter():
            for k, v in sub.attrib.items():
                sm = re.match(r'\{StaticResource\s+(\w+)\}', v)
                if sm and sm.group(1) in styles:
                    for p in styles[sm.group(1)]:
                        paths.add((p, 'resource %s' % sm.group(1)))
        if not name:
            if paths:
                find('D2', window, 'a %s with data bindings has no x:Name, so its rows cannot be checked' % el.tag.split('}')[-1])
            continue
        if paths:
            out[name] = paths
    return out


# ---------------------------------------------------------------- the check

def check(script_text, xamls, rows):
    shapes, added, functions = script_shapes(script_text)
    lists = {}
    for window, xaml in xamls:
        for name, paths in xaml_lists(xaml, window).items():
            lists[name] = (window, paths)
    for name in sorted(set(lists) - set(rows)):
        find('D2', lists[name][0], 'the list %s has data bindings but is not in ROWS' % name)
    for name in sorted(set(rows) - set(lists)):
        find('D2', 'ROWS', 'the list %s is in ROWS but no window has a list of that name with data bindings' % name)
    for name in sorted(set(rows) & set(lists)):
        window, paths = lists[name]
        spec = rows[name]
        literals = []
        for fn, marker, count in spec['rows']:
            if fn not in functions:
                find('D2', 'ROWS', '%s: the function %s does not exist' % (name, fn))
                continue
            mine = [s for s in shapes if s[0] == fn and marker in s[2]]
            if len(mine) != count:
                find('D2', 'ROWS', '%s: %s builds %d [pscustomobject] with the property %s, the table says %d' % (name, fn, len(mine), marker, count))
            literals += mine
        later = set()
        for prop, fn in sorted(spec.get('added', {}).items()):
            if (fn, prop) in added:
                later.add(prop)
                STATS['added'] += 1
            else:
                find('D2', 'ROWS', '%s: %s is said to be added by %s, which does not add it' % (name, prop, fn))
        STATS['lists'] += 1
        STATS['literals'] += len(literals)
        for path, where in sorted(paths):
            STATS['paths'] += 1
            if path in later:
                continue
            for fn, line, keys in literals:
                if path not in keys:
                    near = sorted(k for k in keys if k.lower() == path.lower())
                    hint = ' (the row has %s: a binding path is case-sensitive)' % near[0] if near else ''
                    find('D1', window, '%s: {Binding %s} (%s) is not a property of the rows built by %s (line %d)%s' % (name, path, where, fn, line, hint))


def sources():
    text = '\n'.join(p.read_text(encoding='ascii').replace('\r\n', '\n') for p in sorted((ROOT / 'src').glob('*.ps1')))
    xamls = [(m.group(1), m.group(2)) for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", text, re.S)]
    return text, xamls


# ---------------------------------------------------------------- seeded defects

def window(columns, style_binding='Status'):
    return ('<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">'
            '<Window.Resources><Style x:Key="Row" TargetType="DataGridRow"><Style.Triggers>'
            '<DataTrigger Binding="{Binding %s}" Value="Fail"><Setter Property="Foreground" Value="Red"/></DataTrigger>'
            '</Style.Triggers></Style></Window.Resources>'
            '<DataGrid x:Name="GridA" RowStyle="{StaticResource Row}"><DataGrid.Columns>%s</DataGrid.Columns></DataGrid></Window>'
            % (style_binding, ''.join('<DataGridTextColumn Header="h" Binding="{Binding %s}"/>' % c for c in columns)))


SCRIPT = '''
function Get-Rows {
    param($Items)
    foreach ($i in $Items) {
        [pscustomobject]@{ Name = $i.Name; Severity = $i.Sev; Status = 'Fail' }
    }
    [pscustomobject]@{ Total = 1 }
}
function Get-TwoKinds {
    if ($a) { [pscustomobject]@{ Name = 'x'; Status = 'Pass'; Severity = 'Low' } }
    else { [pscustomobject]@{ Name = 'y'; Status = 'Fail' } }
}
function Show-Rows {
    param($Rows)
    foreach ($r in $Rows) { $r | Add-Member -NotePropertyName CanTick -NotePropertyValue $true -Force }
}
function Set-Marks {
    param($Row)
    Set-PlRowFields -Row $Row -Fields @{ Mark = $true; Edge = '0' }
}
'''
ONE = {'GridA': {'rows': [('Get-Rows', 'Name', 1)]}}
SEEDS = [
    ('D1', 'a column bound to a misspelt property', (SCRIPT, window(['Name', 'Sevrity']), ONE), (SCRIPT, window(['Name', 'Severity']), ONE)),
    ('D1', 'a column bound in the wrong case', (SCRIPT, window(['name']), ONE), (SCRIPT, window(['Name']), ONE)),
    ('D1', 'a row style trigger on a property the rows lack', (SCRIPT, window(['Name'], 'Result'), ONE), (SCRIPT, window(['Name'], 'Status'), ONE)),
    ('D1', 'a property only one of two row literals has', (SCRIPT, window(['Severity']), {'GridA': {'rows': [('Get-TwoKinds', 'Name', 2)]}}),
     (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-TwoKinds', 'Name', 2)]}})),
    ('D1', 'a property that is added afterwards but not listed', (SCRIPT, window(['Name', 'CanTick']), ONE),
     (SCRIPT, window(['Name', 'CanTick']), {'GridA': {'rows': [('Get-Rows', 'Name', 1)], 'added': {'CanTick': 'Show-Rows'}}})),
    ('D1', 'a Path= binding with a mode', (SCRIPT, window(['Path=Sevrity, Mode=OneWay']), ONE), (SCRIPT, window(['Path=Severity, Mode=OneWay']), ONE)),
    ('D1', 'a trigger of the style a row style is based on', (SCRIPT, window(['Name'], 'Result').replace('RowStyle="{StaticResource Row}"', 'RowStyle="{StaticResource Tip}"').replace(
        '</Window.Resources>', '<Style x:Key="Tip" TargetType="DataGridRow" BasedOn="{StaticResource Row}"/></Window.Resources>'), ONE),
     (SCRIPT, window(['Name'], 'Status').replace('RowStyle="{StaticResource Row}"', 'RowStyle="{StaticResource Tip}"').replace(
         '</Window.Resources>', '<Style x:Key="Tip" TargetType="DataGridRow" BasedOn="{StaticResource Row}"/></Window.Resources>'), ONE)),
    ('D1', 'a cell template in the resources, named by a column, bound to a property the rows lack',
     (SCRIPT, window(['Name']).replace('</Window.Resources>', '<DataTemplate x:Key="Cell"><CheckBox IsChecked="{Binding Ticked, Mode=OneWay}"/></DataTemplate></Window.Resources>').replace(
         '</DataGrid.Columns>', '<DataGridTemplateColumn Header="t" CellTemplate="{StaticResource Cell}"/></DataGrid.Columns>'), ONE),
     (SCRIPT, window(['Name']).replace('</Window.Resources>', '<DataTemplate x:Key="Cell"><CheckBox IsChecked="{Binding Status, Mode=OneWay}"/></DataTemplate></Window.Resources>').replace(
         '</DataGrid.Columns>', '<DataGridTemplateColumn Header="t" CellTemplate="{StaticResource Cell}"/></DataGrid.Columns>'), ONE)),
    ('D2', 'a list that is not in the table', (SCRIPT, window(['Name']), {}), (SCRIPT, window(['Name']), ONE)),
    ('D2', 'a table entry for a list no window has', (SCRIPT, window(['Name']), dict(ONE, GridB={'rows': [('Get-Rows', 'Name', 1)]})), (SCRIPT, window(['Name']), ONE)),
    ('D2', 'a function that does not exist', (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-Rowz', 'Name', 1)]}}), (SCRIPT, window(['Name']), ONE)),
    ('D2', 'a marker no literal of the function has', (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-Rows', 'Nam', 1)]}}), (SCRIPT, window(['Name']), ONE)),
    ('D2', 'a row literal the table does not count', (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-TwoKinds', 'Name', 1)]}}),
     (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-TwoKinds', 'Name', 2)]}})),
    ('D2', 'one of several added properties nothing adds', (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-Rows', 'Name', 1)], 'added': {'Hint': 'Set-Marks'}}}),
     (SCRIPT, window(['Name', 'Mark', 'Edge']), {'GridA': {'rows': [('Get-Rows', 'Name', 1)], 'added': {'Mark': 'Set-Marks', 'Edge': 'Set-Marks'}}})),
    ('D2', 'an added property nothing adds', (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-Rows', 'Name', 1)], 'added': {'Tick': 'Show-Rows'}}}),
     (SCRIPT, window(['Name']), {'GridA': {'rows': [('Get-Rows', 'Name', 1)], 'added': {'CanTick': 'Show-Rows'}}})),
]


def selftest():
    bad = 0
    for rule, what, defect, clean in SEEDS:
        for case, want in ((defect, True), (clean, False)):
            del FINDINGS[:]
            check(case[0], [('seed', case[1])], case[2])
            got = any(f[0] == rule for f in FINDINGS)
            if want and not got:
                print('bindcheck selftest: %s NOT caught: %s' % (rule, what))
                bad += 1
            if not want and FINDINGS:
                print('bindcheck selftest: clean twin of "%s" reported: %s' % (what, FINDINGS[0][2]))
                bad += 1
    del FINDINGS[:]
    for k in STATS:
        STATS[k] = 0
    rules = sorted({s[0] for s in SEEDS})
    if bad:
        return False
    print('bindcheck selftest: %d seeded defects over %d rules (%s), each caught and each clean twin passed' % (len(SEEDS), len(rules), ', '.join(rules)))
    return True


def main():
    if not selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    text, xamls = sources()
    check(text, xamls, ROWS)
    for rule, where, msg in FINDINGS:
        print('%s %s: %s' % (rule, where, msg))
    print('bindcheck: %d lists, %d binding paths checked against %d row literals (%d properties added afterwards); %d finding(s)'
          % (STATS['lists'], STATS['paths'], STATS['literals'], STATS['added'], len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
