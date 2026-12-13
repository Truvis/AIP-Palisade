#!/usr/bin/env python3
"""
Static checks for dist/Palisade.ps1 that do not need PowerShell:

  1. tree-sitter PowerShell parse (syntax errors / missing tokens)
  2. every Verb-Pl* command that is called is defined, and every -Parameter passed to it
     is declared in that function's param block
  3. duplicate function definitions
  4. constructs that only work in PowerShell 7 (the script must also run in 5.1)
  5. assignments to automatic variables ($PID, $Host, $Input, $Args, ...)
  6. every XAML document is well-formed XML, every control the code uses is named in one of them, and every
     element the code looks up with FindName is named in a window or in the title bar frame
  7. $script:Pl.<Key> / $script:Ui.<Key> members that are read but never assigned
  8. ConvertFrom-Json / ConvertTo-Json outside their wrappers (PS7 turns ISO strings into DateTime;
     5.1 writes DateTime as /Date()/ and wraps arrays)
  9. functions that are defined but never referenced (dead code hides missing wiring)
 10. Stop-Service outside Set-PlServiceState (dependent services must be logged)
 11. hex literals >= 0x80000000 (PowerShell parses them as negative Int32)
 12. ATT&CK technique IDs that are revoked, deprecated or unknown (tools/attack_enterprise.json)
 13. XAML: every {StaticResource} key is defined in the same window or in both sets of base styles, every Button
     and TabItem shows an icon, every icon glyph written anywhere is a code point that exists in both Segoe Fluent
     Icons and Segoe MDL2 Assets, and every font family is one Palisade uses
 14. wiring: every button has a click handler (and every handler a button), every background job that the
     GUI starts is handled by the worker (and every handled job is started), every message type the
     engine sends is handled by the GUI (and every handled type is sent), and every list whose rows open the
     details window ($script:PlGridKinds) is a list of the main window that is wired for a double-click, Enter
     and the context menu; a double-click and Enter open the details window and nothing else, a click on a
     Hardened box only ticks it, and Review and apply plans the ticks
 15. tooltips: every Button, CheckBox and ComboBox explains itself in a ToolTip (a full sentence), and the
     grids that list checks or planned changes use a row style whose ToolTip shows what the item does and
     its side effects ({Binding Tip})
 16. --source (the commented build): every function opens with a comment-based help block with .SYNOPSIS
 17. --compact (the production build): no comments are left except the script help block and the build
     notice, and no blank lines are left outside here-strings
 18. GUI and command line parity: every button and option of the main window, the review dialog, the
     details window and the About window maps to script parameters (GUI_CLI) or is listed as a window-only convenience (GUI_ONLY),
     every parameter the map names exists in the script's param block, and every command a row can offer
     (New-PlCommand -Id) has a command-line form (ITEM_CLI) or is window-only (ITEM_ONLY)
 19. the inventory feeds table ($script:PlInvFeeds) names, for every collector, exactly the checks that
     collector can tag, and every inventory check has a collector: Re-check runs only the collectors a check
     needs, and a collector that fails marks exactly its checks as errors; each place of the Hiding part
     names exactly the checks its body can tag, as a place that fails or could not read a key marks those
 20. Export-Csv / ConvertTo-Csv outside Export-PlCsv (cells would reach a spreadsheet without the formula
     and hidden-character handling)
 21. every WMI call (Get-CimInstance, Invoke-CimMethod, Remove-CimInstance) has a time limit
     (-OperationTimeoutSec): a WMI provider that stops answering would hold the scan for good

Exit code 1 on any finding. Requires: pip install tree-sitter tree-sitter-language-pack
"""
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

try:
    from tree_sitter_language_pack import get_parser
except ImportError:
    sys.exit('pslint: tree-sitter-language-pack 1.x is needed (2.x has no get_parser, 0.x does not parse every construct Palisade uses): pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0')

COMMON = {'verbose', 'debug', 'erroraction', 'warningaction', 'informationaction', 'errorvariable',
          'warningvariable', 'informationvariable', 'outvariable', 'outbuffer', 'pipelinevariable',
          'whatif', 'confirm'}
AUTOMATIC = ['PID', 'Host', 'Input', 'Args', 'Error', 'Home', 'PSItem', 'This', 'Event', 'PSCmdlet',
             'MyInvocation', 'PSBoundParameters', 'ExecutionContext', 'ShellId', 'PSVersionTable',
             'IsWindows', 'IsLinux', 'IsMacOS', 'Sender', 'EventArgs', 'Matches']


# Icon code points verified on Microsoft Learn to exist, with the same name, in Segoe Fluent Icons (Windows 11)
# and Segoe MDL2 Assets (Windows 10), so the WPF fallback "Segoe Fluent Icons, Segoe MDL2 Assets" never shows a box:
# https://learn.microsoft.com/windows/apps/design/style/segoe-fluent-icons-font
# https://learn.microsoft.com/windows/apps/design/style/segoe-ui-symbol-font
WIRING_COUNTS = {}
# Fonts that ship with Windows 10 and 11 (Segoe Fluent Icons with 11 only, hence the fallback to Segoe MDL2 Assets).
KNOWN_FONTS = {'Segoe UI', 'Consolas', 'Segoe Fluent Icons', 'Segoe MDL2 Assets'}

ICON_GLYPHS = {
    0xE711: 'Cancel', 0xE721: 'Search', 0xE73E: 'CheckMark', 0xE722: 'Camera', 0xE72C: 'Refresh', 0xE72E: 'Lock', 0xE74E: 'Save',
    0xE777: 'UpdateRestore', 0xE7A6: 'Redo', 0xE7A7: 'Undo', 0xE7C4: 'TaskView', 0xE7EF: 'Admin', 0xE80F: 'Home',
    0xE81C: 'History', 0xE838: 'FolderOpen', 0xE8AB: 'Switch', 0xE8B3: 'SelectAll', 0xE8C8: 'Copy', 0xE8E5: 'OpenFile',
    0xE8E6: 'ClearSelection', 0xE8FB: 'Accept', 0xE8FD: 'BulletedList', 0xE8FF: 'Preview', 0xE945: 'LightningBolt',
    0xE946: 'Info', 0xE9F9: 'ReportDocument', 0xEA18: 'Shield', 0xEB95: 'Certificate',
    # The buttons of Palisade's own title bar (src/78_theme.ps1).
    0xE8BB: 'ChromeClose', 0xE921: 'ChromeMinimize', 0xE922: 'ChromeMaximize', 0xE923: 'ChromeRestore',
}


# Rule 18: what each control of the window does from the command line. Keep in step with the table in
# src/85_cli.ps1 and README "Command line".
GUI_CLI = {
    'BtnScan': ['NoGui'], 'ChkSkipInv': ['SkipInventory'], 'BtnExport': ['NoGui', 'OutputPath', 'ReportFormat', 'ReportSection'], 'BtnRecheck': ['NoGui', 'Check'],
    'GridProfiles': ['ListProfiles'], 'BtnProfilePreview': ['Profile'], 'BtnProfileOpen': ['Profile'], 'BtnProfileReload': ['ListProfiles'],
    'BtnSaveProfile': ['SaveProfile', 'Check', 'ProfileName', 'ProfileDescription'],
    'BtnHarden': ['Check', 'Mode'], 'BtnDefault': ['Check', 'Mode'], 'BtnTickReview': ['Check', 'Mode'], 'GridToggles': ['ListToggles', 'Toggle', 'ToggleOff'],
    'BtnInvAction': ['ListInventory', 'InventoryAction'], 'BtnCopyInv': ['ListInventory', 'OutputPath'],
    'BtnJrnReload': ['Journal'], 'BtnJrnOpen': ['Journal', 'JournalPath'], 'BtnRestore': ['Restore', 'Batch'], 'BtnReplay': ['Replay', 'Batch'],
    'ChkAllowUntrusted': ['AllowUntrusted'], 'BtnJrnExport': ['ExportJournal', 'Batch'], 'BtnJrnReport': ['ExportJournal'],
    'BtnSnapSave': ['Snapshot'], 'BtnSnapCompare': ['CompareTo'], 'BtnSnapExport': ['CompareTo', 'OutputPath'],
    'BtnSelAll': ['Include'], 'BtnSelNone': ['Exclude'], 'GridPlan': ['Include', 'Exclude'], 'ChkRestorePoint': ['RestorePoint'],
    'BtnApply': ['Apply', 'Confirm', 'WhatIf'], 'BtnAbout': ['About'], 'CmbTheme': ['Theme'],
    'BtnReportSave': ['NoGui', 'OutputPath', 'ReportFormat', 'ReportSection'], 'ChkReportFull': ['ReportSection'],
    'BtnReportAll': ['ReportSection'], 'BtnReportNone': ['ReportSection'],
    'ChkReportHtml': ['ReportFormat'], 'ChkReportMd': ['ReportFormat'], 'ChkReportTxt': ['ReportFormat'], 'ChkReportCsv': ['ReportFormat'],
    'ChkReportJson': ['ReportFormat'],
}
# The six command slots of the details window run whatever the row offers; each such command is in ITEM_CLI or
# ITEM_ONLY below, so the slots as a whole map to the parameters those commands use.
for _n in range(1, 7):
    GUI_CLI['BtnItemAct%d' % _n] = ['Check', 'Mode', 'InventoryAction', 'Restore', 'Replay', 'Batch', 'Include']
GUI_ONLY = {
    'BtnDataDir': 'opens the data folder in Explorer', 'BtnElevate': 'restarts the window as administrator',
    'BtnProfileFolder': 'opens the Profiles folder in Explorer', 'BtnOpenLoc': 'opens a file location in Explorer',
    'BtnOpenLog': 'opens the log in Notepad', 'BtnCancel': 'closes the review without changes',
    'BtnCheckItem': 'opens the details window of the selected check; what it offers is in ITEM_CLI',
    'BtnInvItem': 'opens the details window of the selected inventory item; what it offers is in ITEM_CLI',
    'BtnEntryItem': 'opens the details window of the selected change or batch; what it offers is in ITEM_CLI',
    'BtnItemCopy': 'copies the text of the details window', 'BtnItemClose': 'closes the details window without changes',
    'BtnAboutCopy': 'copies the text of the About window', 'BtnAboutClose': 'closes the About window',
    'BtnReportCancel': 'closes the Export report window without writing', 'ChkReportOpen': 'opens the report when it is written',
    'BtnStop': 'stops a scan or re-check of the window part-way; a scan from the command line stops with Ctrl+C',
    'BtnTickClear': 'takes the ticks of the Hardened boxes away; nothing is written',
}
# Rule 18, per command of a row (the Id given to New-PlCommand in src/77_commands.ps1).
ITEM_CLI = {
    'Harden': ['Check', 'Mode'], 'Default': ['Check', 'Mode'], 'Off': ['Check', 'Mode'], 'Recheck': ['NoGui', 'Check'],
    'Action': ['ListInventory', 'InventoryAction'], 'Restore': ['Restore', 'Batch', 'Include'], 'Replay': ['Replay', 'Batch', 'Include'],
}
ITEM_ONLY = {
    'Route': 'opens a Windows page or console', 'ShowItems': 'filters the inventory list of the window', 'ShowCheck': 'selects a check in the window',
    'OpenLoc': 'opens a file location in Explorer', 'Report': 'opens a change report in the browser', 'None': 'a sentence, nothing runs',
}


def blank_strings_and_comments(src):
    """Replace string literal and comment contents with spaces (keeps offsets and newlines)."""
    out = list(src)
    i, n = 0, len(src)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != '\n':
                out[k] = ' '
    while i < n:
        ch = src[i]
        if src.startswith("@'", i) and (i + 2 < n and src[i + 2] in '\r\n'):
            end = src.find("\n'@", i)
            end = n if end < 0 else end + 3
            blank(i, end)
            i = end
        elif src.startswith('@"', i) and (i + 2 < n and src[i + 2] in '\r\n'):
            end = src.find('\n"@', i)
            end = n if end < 0 else end + 3
            blank(i, end)
            i = end
        elif src.startswith('<#', i):
            end = src.find('#>', i)
            end = n if end < 0 else end + 2
            blank(i, end)
            i = end
        elif ch == '#':
            end = src.find('\n', i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif ch == "'":
            j = i + 1
            while j < n:
                if src[j] == "'" and j + 1 < n and src[j + 1] == "'":
                    j += 2
                    continue
                if src[j] == "'":
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        elif ch == '"':
            j = i + 1
            while j < n:
                if src[j] == '`':
                    j += 2
                    continue
                if src[j] == '"' and j + 1 < n and src[j + 1] == '"':
                    j += 2
                    continue
                if src[j] == '"':
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        else:
            i += 1
    return ''.join(out)


def main():
    flags = {a for a in sys.argv[1:] if a.startswith('--')}
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    path = pathlib.Path(args[0] if args else 'dist/Palisade.ps1')
    src = path.read_text(encoding='ascii')
    code = src.replace('\r\n', '\n')
    findings = []

    def add(line, msg):
        findings.append((line, msg))

    parser = get_parser('powershell')
    tree = parser.parse(code.encode('ascii'))
    root = tree.root_node

    # 1. syntax
    def errors(node):
        if node.type == 'ERROR' or node.is_missing:
            add(node.start_point[0] + 1, 'parse: %s near %r' % ('missing token' if node.is_missing else 'syntax error', node.text[:70].decode('ascii', 'replace')))
            return
        for c in node.children:
            errors(c)
    errors(root)

    # 2/3. functions and parameters
    funcs = {}

    def nearest(node, types):
        p = node.parent
        while p is not None:
            if p.type in types:
                return p
            p = p.parent
        return None

    def collect(node):
        if node.type == 'function_statement':
            name_node = next((c for c in node.children if c.type == 'function_name'), None)
            if name_node is not None:
                name = name_node.text.decode().lower()
                params = set()
                stack = list(node.children)
                while stack:
                    x = stack.pop()
                    if x.type in ('function_statement', 'script_block_expression'):
                        continue
                    if x.type == 'param_block':
                        for v in x.children:
                            if v.type == 'parameter_list':
                                for sp in v.children:
                                    if sp.type == 'script_parameter':
                                        var = next((y for y in sp.children if y.type == 'variable'), None)
                                        if var is not None:
                                            params.add(var.text.decode()[1:].lower())
                        continue
                    stack.extend(x.children)
                if name in funcs:
                    add(node.start_point[0] + 1, 'duplicate function definition: ' + name)
                funcs[name] = (params, node.start_point[0] + 1)
        for c in node.children:
            collect(c)
    collect(root)

    calls = 0

    def check_calls(node):
        nonlocal calls
        if node.type == 'command':
            cn = next((c for c in node.children if c.type == 'command_name'), None)
            if cn is not None:
                name = cn.text.decode()
                if re.match(r'^[A-Z][a-z]+-Pl[A-Za-z0-9]+$', name):
                    calls += 1
                    key = name.lower()
                    if key not in funcs:
                        add(node.start_point[0] + 1, 'call to undefined function ' + name)
                    else:
                        declared = funcs[key][0]
                        for ce in node.children:
                            if ce.type != 'command_elements':
                                continue
                            for p in ce.children:
                                if p.type == 'command_parameter':
                                    pn = p.text.decode().lstrip('-').rstrip(':').lower()
                                    if pn not in declared and pn not in COMMON:
                                        add(p.start_point[0] + 1, '%s has no parameter -%s (declared: %s)' % (name, pn, ', '.join(sorted(declared)) or 'none'))
        for c in node.children:
            check_calls(c)
    check_calls(root)

    # Function names used as strings (catalog eval hooks, worker dispatch) must exist too.
    for m in re.finditer(r"""['"]((?:Get|Test|Invoke|New|Set)-Pl[A-Za-z0-9]+)['"]""", code):
        if m.group(1).lower() not in funcs:
            add(code[:m.start()].count('\n') + 1, 'string references undefined function ' + m.group(1))

    # 4/5. PowerShell 7-only constructs and automatic variable assignment (strings/comments blanked)
    bare = blank_strings_and_comments(code)
    ps7 = [
        (r'\?\?=?', 'null-coalescing operator (PS7 only)'),
        (r'\?\.[A-Za-z]', 'null-conditional member access (PS7 only)'),
        (r'(?<![&\w])&&(?!&)', 'pipeline chain && (PS7 only)'),
        (r'\|\|', 'pipeline chain || (PS7 only)'),
        (r'-AsHashtable\b', 'ConvertFrom-Json -AsHashtable (PS6+ only)'),
        (r'ConvertFrom-Json[^\n|]*-Depth\b', 'ConvertFrom-Json -Depth (PS6.2+ only)'),
        (r'ForEach-Object\s+-Parallel', 'ForEach-Object -Parallel (PS7 only)'),
        (r'\$PSStyle\b', '$PSStyle (PS7.2+ only)'),
        (r'\bJoin-String\b', 'Join-String (PS6.2+ only)'),
        (r'-replace\s+[^\n,]+,\s*\{', '-replace with a script block (PS6+ only)'),
        (r'\bCheckpoint-Computer\b', 'Checkpoint-Computer (Windows PowerShell only)'),
        (r'\bGet-WmiObject\b', 'Get-WmiObject (not in PS7)'),
        (r'::new\(', None),
    ]
    for pat, why in ps7:
        if why is None:
            continue
        for m in re.finditer(pat, bare):
            add(bare[:m.start()].count('\n') + 1, why)
    for m in re.finditer(r"\.Split\('([^']{2,})'\)", code):
        add(code[:m.start()].count('\n') + 1, ".Split() with a multi-character string splits on each character in 5.1 but on the whole string in 7")
    auto = r'(?i)(?:\$(' + '|'.join(AUTOMATIC) + r')\s*=(?!=))|(?:foreach\s*\(\s*\$(' + '|'.join(AUTOMATIC) + r')\s+in\b)'
    for m in re.finditer(auto, bare):
        add(bare[:m.start()].count('\n') + 1, 'assignment to automatic variable $' + (m.group(1) or m.group(2)))

    # 6. XAML (and 13: resources and icons)
    names = set()
    # The base styles every window starts from come in two versions (src/78_theme.ps1); a window may use a key both have.
    base = [set(re.findall(r'x:Key="(\w+)"', bm.group(1))) for bm in re.finditer(r"\$script:PlStyles(?:Own|Stock)\s*=\s*@'\n(.*?)\n'@", code, re.S)]
    base_keys = set.intersection(*base) if len(base) == 2 else set()
    if len(base) != 2:
        add(1, 'XAML: expected the two sets of base styles ($script:PlStylesOwn and $script:PlStylesStock), found %d' % len(base))
    # A font family that is misspelt falls back to another font without a word, and an icon then shows as a box.
    for fm in re.finditer(r'FontFamily"\s+Value="([^"]+)"|FontFamily="([^"]+)"', code):
        for fam in (fm.group(1) or fm.group(2)).split(','):
            if fam.strip() not in KNOWN_FONTS:
                add(code[:fm.start()].count('\n') + 1, 'font family %r is not one of the fonts Palisade uses (%s)' % (fam.strip(), ', '.join(sorted(KNOWN_FONTS))))
    # Every icon glyph written anywhere (a window, the title bar, code) is one of the verified code points.
    for gm in re.finditer(r'&#x([0-9A-Fa-f]+);|\b0x(E[0-9A-Fa-f]{3})\b', code):
        cp = int(gm.group(1) or gm.group(2), 16)
        if cp not in ICON_GLYPHS:
            add(code[:gm.start()].count('\n') + 1, 'glyph U+%04X is not in the list of code points verified in both icon fonts' % cp)
    for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S):
        xline = code[:m.start()].count('\n') + 1
        try:
            doc = ET.fromstring(m.group(2))
        except ET.ParseError as e:
            add(xline, 'XAML %s is not well-formed: %s' % (m.group(1), e))
            continue
        keys = set()
        for el in doc.iter():
            for k, v in el.attrib.items():
                if k.endswith('}Name') or k == 'Name':
                    names.add(v)
                if k.endswith('}Key'):
                    keys.add(v)
        for el in doc.iter():
            for k, v in el.attrib.items():
                for ref in re.findall(r'\{StaticResource\s+([^{}\s]+)\}', v):
                    if ref not in keys and ref not in base_keys:
                        add(xline, 'XAML %s: StaticResource %s is not defined in this window' % (m.group(1), ref))
        for el in doc.iter():
            tag = el.tag.split('}')[-1]
            if tag not in ('Button', 'TabItem'):
                continue
            label = el.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Name') or el.attrib.get('AutomationProperties.Name', tag)
            scope = el
            if tag == 'TabItem':   # only the header: a tab's content holds buttons with their own icons
                scope = next((h for h in el if h.tag.split('}')[-1] == 'TabItem.Header'), None)
            glyphs = [] if scope is None else [t.attrib.get('Text', '') for t in scope.iter() if t.tag.split('}')[-1] == 'TextBlock' and 'Icon' in t.attrib.get('Style', '')]
            if len(glyphs) != 1:
                add(xline, 'XAML %s: %s %s has %d icon glyphs (expected 1)' % (m.group(1), tag, label, len(glyphs)))
                continue
            if len(glyphs[0]) != 1 or ord(glyphs[0]) not in ICON_GLYPHS:
                add(xline, 'XAML %s: %s %s uses glyph %r, which is not in the verified list' % (m.group(1), tag, label, glyphs[0]))
            if not el.attrib.get('AutomationProperties.Name'):
                add(xline, 'XAML %s: %s %s has no AutomationProperties.Name (screen readers would read the glyph)' % (m.group(1), tag, label))
    used = set()
    for m in re.finditer(r'\$(?:c|rc|ic|ac|script:Ui\.C)\.((?:Btn|Txt|Grid|Cmb|Chk|Prog|Cards|Tabs)\w*)', code):
        used.add((m.group(1), code[:m.start()].count('\n') + 1))
    for m in re.finditer(r"@\(((?:\s*'(?:Btn|Grid|Txt|Chk|Cmb)\w+'\s*,?)+)\)", code):
        for n in re.findall(r"'(\w+)'", m.group(1)):
            used.add((n, code[:m.start()].count('\n') + 1))
    for n, line in sorted(used):
        if n not in names:
            add(line, 'control %s is not named in any XAML' % n)
    # Elements the code looks up by name (FindName): in a window definition or in the title bar frame. A name that
    # is not there gives $null, and the code that follows quietly does nothing.
    chrome = re.search(r"\$script:PlChromeHead\s*=\s*@'\n(.*?)\n'@", code, re.S)
    frame_names = set(re.findall(r'x:Name="(\w+)"', chrome.group(1))) if chrome else set()
    looked_up = 0
    for fm in re.finditer(r"\.FindName\('(\w+)'\)", code):
        looked_up += 1
        if fm.group(1) not in names and fm.group(1) not in frame_names:
            add(code[:fm.start()].count('\n') + 1, 'FindName(%r): no window definition and no title bar frame has an element of that name' % fm.group(1))
    WIRING_COUNTS['lookups'] = looked_up

    # 15. tooltips on controls, and side-effect tooltips on the rows of check and plan grids
    TIP_GRIDS = {'GridChecks', 'GridToggles', 'GridTop', 'GridPlan'}
    # Row properties a control may take its tooltip from, and what keeps each a full sentence.
    BOUND_TIPS = {'SwitchHint': 'tests/item_harness.py, rule J12, holds the tip of every switch to say what a click does or why it cannot be clicked; tests/Items.Tests.ps1 holds a ticked box to its Ticked sentence'}
    tipped_grids = 0
    for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S):
        xline = code[:m.start()].count('\n') + 1
        try:
            doc = ET.fromstring(m.group(2))
        except ET.ParseError:
            continue
        row_tip = {}
        for el in doc.iter():
            if el.tag.split('}')[-1] == 'Style' and el.attrib.get('TargetType') == 'DataGridRow':
                key = el.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Key', '')
                row_tip[key] = any(st.tag.split('}')[-1] == 'Setter' and st.attrib.get('Property') == 'ToolTip'
                                   and st.attrib.get('Value') == '{Binding Tip}' for st in el.iter())
        for el in doc.iter():
            tag = el.tag.split('}')[-1]
            label = el.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Name') or el.attrib.get('Content') or tag
            if tag in ('Button', 'CheckBox', 'ComboBox'):
                tip = el.attrib.get('ToolTip', '')
                # A tooltip taken from the row is a sentence when the rule named here holds it to be one.
                bound = re.match(r'^\{Binding (\w+)\}$', tip)
                if bound and bound.group(1) in BOUND_TIPS:
                    continue
                if len(tip) < 15 or not tip.rstrip().endswith('.'):
                    add(xline, 'XAML %s: %s %s needs a ToolTip sentence that says what it does' % (m.group(1), tag, label))
            if tag == 'DataGrid' and el.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Name') in TIP_GRIDS:
                rs = re.match(r'\{StaticResource\s+(\w+)\}', el.attrib.get('RowStyle', ''))
                if not rs or not row_tip.get(rs.group(1)):
                    add(xline, 'XAML %s: %s rows must use a style with ToolTip="{Binding Tip}" (what it does, side effects)' % (m.group(1), label))
                else:
                    tipped_grids += 1
    if tipped_grids != len(TIP_GRIDS):
        add(1, 'expected %d check/plan grids with side-effect row tooltips, found %d' % (len(TIP_GRIDS), tipped_grids))
    WIRING_COUNTS['tipgrids'] = tipped_grids

    # 14. wiring: buttons -> actions, GUI jobs -> worker, engine messages -> GUI
    xaml_buttons = {}
    for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S):
        try:
            doc = ET.fromstring(m.group(2))
        except ET.ParseError:
            continue
        for el in doc.iter():
            if el.tag.split('}')[-1] == 'Button':
                n = el.attrib.get('{http://schemas.microsoft.com/winfx/2006/xaml}Name')
                xaml_buttons[n] = (m.group(1), el.attrib.get('IsCancel') == 'True')
    wired = set()
    wm = re.search(r"foreach \(\$n in @\(([^)]*)\)\) \{\s*\$c\[\$n\]\.Add_Click", code)
    if wm:
        wired |= set(re.findall(r"'(\w+)'", wm.group(1)))
    else:
        add(1, 'wiring: the button handler loop in Connect-PlUiEvents was not found')
    actions = set(re.findall(r"\$A\['(Btn\w+)'\]\s*=", code))
    direct = set(re.findall(r"\$(?:rc|ic|ac|c)\.(Btn\w+)\.Add_Click\(", code))
    # The command slots of the details window share one routed click handler that picks them by name.
    slots = ('ButtonBase]::ClickEvent' in code and "-like 'BtnItemAct*'" in code)
    for n, (win, cancel) in sorted(xaml_buttons.items(), key=lambda kv: str(kv[0])):
        if win == 'PlMainXaml':
            if n not in wired: add(1, 'wiring: button %s is not in the Connect-PlUiEvents loop' % n)
            if n not in actions: add(1, 'wiring: button %s has no $A action' % n)
        elif not (n in direct or cancel or (slots and re.match(r'^BtnItemAct\d+$', str(n)))):
            add(1, 'wiring: dialog button %s has neither a click handler nor IsCancel' % n)
    # Lists whose rows open the details window: the table, the loop that wires them, and the window must agree.
    gk = re.search(r'^\$script:PlGridKinds = @\{(.*?)\}', code, re.M)
    kinds = set(re.findall(r'(\w+) = \'', gk.group(1))) if gk else set()
    lm = re.search(r"foreach \(\$n in @\(([^)]*)\)\) \{\s*\$c\[\$n\]\.ContextMenu = New-Object", code)
    looped = set(re.findall(r"'(\w+)'", lm.group(1))) if lm else set()
    grids = set(re.findall(r'<DataGrid x:Name="(\w+)"', next((m.group(2) for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S) if m.group(1) == 'PlMainXaml'), '')))
    if not kinds or kinds != looped:
        add(1, 'wiring: the lists in $script:PlGridKinds (%s) are not the lists wired for the details window (%s)' % (sorted(kinds), sorted(looped)))
    for g in sorted(kinds - grids):
        add(1, 'wiring: %s is in $script:PlGridKinds but is not a list of the main window' % g)
    if lm:
        # The loop only: the handlers of other lists follow it and must not count for these.
        stop = code.find('\n    }\n', lm.end())
        body = code[lm.end():stop if stop > 0 else lm.end()]
        for ev in ('Add_MouseDoubleClick', 'Add_PreviewKeyDown', 'Add_PreviewMouseRightButtonDown', 'Add_ContextMenuOpening'):
            if ev not in body:
                add(1, 'wiring: the lists that open the details window have no %s handler' % ev)
        # A double-click, Enter and Alt+Enter open the details window of the row, in every list alike: a list where
        # a double-click changed something and one where it opened the row looked the same and acted differently.
        if body.count('Open-PlRowItem -GridName') < 2:
            add(1, 'wiring: a double-click and Enter on a row must both open its details window (Open-PlRowItem)')
        if '::System' not in body:
            add(1, 'wiring: Alt+Enter on a row must open its details window too (the key arrives as a system key)')
        for gone in ('Invoke-PlRowDefault', 'Invoke-PlRowSwitch', 'Start-PlJob', 'Invoke-PlItemCommand'):
            if gone in body:
                add(1, 'wiring: the row handlers of the lists run %s; a double-click or Enter only opens the details window' % gone)
    WIRING_COUNTS['rowlists'] = len(kinds)
    for n in sorted((wired | actions) - {k for k, v in xaml_buttons.items() if v[0] == 'PlMainXaml'}):
        add(1, 'wiring: %s is wired or has an action but is not a button in the main window' % n)
    started = set(re.findall(r"Start-PlJob -Job '(\w+)'", code)) | set(re.findall(r"\bJob = '(\w+)'", code))
    wj = re.search(r'function Invoke-PlWorkerJob \{(.*?)\n\}', code, re.S)
    handled = set(re.findall(r"\$Job -eq '(\w+)'", wj.group(1))) if wj else set()
    for j in sorted(started - handled): add(1, 'wiring: job %s is started by the GUI but not handled by Invoke-PlWorkerJob' % j)
    for j in sorted(handled - started): add(1, 'wiring: job %s is handled by the worker but never started' % j)
    sent = set(re.findall(r"Send-PlMessage -Type '(\w+)'", code))
    um = re.search(r'function Invoke-PlUiMessage \{(.*?)\n\}', code, re.S)
    cases = set(re.findall(r"(?m)^\s*'(\w+)' \{", um.group(1))) if um else set()
    for t in sorted(sent - cases): add(1, 'wiring: message %s is sent but Invoke-PlUiMessage has no case for it' % t)
    for t in sorted(cases - sent): add(1, 'wiring: Invoke-PlUiMessage handles %s, which is never sent' % t)
    WIRING_COUNTS.update(buttons=len(xaml_buttons), jobs=len(started), messages=len(sent))

    # 14b. every command of a row has something behind it, and nothing falls through without a word
    made = set(re.findall(r"New-PlCommand -Id '(\w+)'", code))
    wmodes = re.search(r'^\$script:PlWriteModes = @\{(.*?)^\}', code, re.M | re.S)
    if wmodes:
        made |= set(re.findall(r"\bId = '(\w+)'", wmodes.group(1)))
    else:
        add(1, 'wiring: $script:PlWriteModes was not found')
    runner = re.search(r'function Invoke-PlItemCommand \{(.*?)\n\}', code, re.S)
    behind = set(re.findall(r"\$id -eq '(\w+)'", runner.group(1))) if runner else set()
    if not runner:
        add(1, 'wiring: Invoke-PlItemCommand was not found')
    for i in sorted(made - behind - {'None'}):
        add(1, 'wiring: the command %s is offered by a row but Invoke-PlItemCommand has no branch for it (a click would do nothing)' % i)
    for i in sorted(behind - made):
        add(1, 'wiring: Invoke-PlItemCommand has a branch for %s, which no row offers' % i)
    if runner and not re.search(r"\n    else \{ throw ", runner.group(1)):
        add(1, 'wiring: Invoke-PlItemCommand must end with an else that throws, so an unknown command is an error and not a click that does nothing')
    WIRING_COUNTS['commands'] = len(made - {'None'})

    # 14c. the switch of a setting: every list of settings has the Hardened box, and its clicks are handled
    setting_lists = set(re.findall(r"(\w+) = 'Check'", gk.group(1))) if gk else set()
    sm = re.search(r"foreach \(\$n in @\(([^)]*)\)\) \{\s*\$c\[\$n\]\.AddHandler\(\[System\.Windows\.Controls\.Primitives\.ButtonBase\]::ClickEvent", code)
    clicked = set(re.findall(r"'(\w+)'", sm.group(1))) if sm else set()
    if not setting_lists or setting_lists != clicked:
        add(1, 'wiring: the lists of settings in $script:PlGridKinds (%s) are not the lists whose Hardened box is handled (%s)' % (sorted(setting_lists), sorted(clicked)))
    main_xaml = next((m.group(2) for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S) if m.group(1) == 'PlMainXaml'), '')
    cell = re.search(r'<DataTemplate x:Key="SwitchCell">(.*?)</DataTemplate>', main_xaml, re.S)
    if not cell:
        add(1, 'wiring: the SwitchCell template of the Hardened box is not in the main window')
    else:
        for need in ('{Binding SwitchShow, Mode=OneWay', '{Binding SwitchCan, Mode=OneWay', '{Binding SwitchHint}', '{Binding SwitchEdge, Mode=OneWay', 'ToolTipService.ShowOnDisabled="True"'):
            if need not in cell.group(1):
                add(1, 'wiring: the Hardened box lacks %s (it shows the ticked position, frames a tick that is not applied yet, and a box that cannot be clicked must still say why)' % need)
    for g in sorted(setting_lists):
        gm = re.search(r'<DataGrid x:Name="%s"(.*?)</DataGrid>' % g, main_xaml, re.S)
        if not gm or 'CellTemplate="{StaticResource SwitchCell}"' not in gm.group(1):
            add(1, 'wiring: the list of settings %s has no Hardened column' % g)
    # A question asked with a warning names No as the button Enter presses: the review can be reached and applied
    # with the keyboard alone, and Enter pressed once too often must not answer Yes to lowering protection.
    asked = 0
    for line_no, line in enumerate(code.split('\n'), 1):
        if 'Show-PlMessage' in line and "-Buttons 'YesNo'" in line and "-Icon 'Warning'" in line:
            asked += 1
            if "-Default 'No'" not in line:
                add(line_no, "a Yes/No question with a warning must pass -Default 'No' to Show-PlMessage")
    if asked < 3:
        add(1, 'wiring: expected at least three Yes/No questions with a warning (risky changes, untrusted entries, close while busy), found %d' % asked)
    # A click on a Hardened box ticks it and writes nothing: no plan starts from the click, only from Review and apply.
    fm = re.search(r'function Invoke-PlSwitchClick \{(.*?)\n\}', code, re.S)
    if not fm or 'Switch-PlTick -Row' not in fm.group(1) or 'Start-PlJob' in fm.group(1) or 'Invoke-PlItemCommand' in fm.group(1):
        add(1, 'wiring: Invoke-PlSwitchClick must tick the box (Switch-PlTick) and start nothing')
    fm = re.search(r'function Start-PlTickReview \{(.*?)\n\}', code, re.S)
    if not fm or "Start-PlJob -Job 'PlanTicks'" not in fm.group(1) or 'Get-PlRowSwitch -Row' not in fm.group(1):
        add(1, 'wiring: Start-PlTickReview must work each tick out again from its row (Get-PlRowSwitch) and plan them as one review (PlanTicks)')
    # The context menu shows in bold what a double-click does: the details window.
    fm = re.search(r'function Show-PlRowMenu \{(.*?)\n\}', code, re.S)
    if not fm or not re.search(r"\$open\.FontWeight = \[System\.Windows\.FontWeights\]::Bold", fm.group(1)):
        add(1, 'wiring: Show-PlRowMenu must show Details and actions in bold, as what a double-click or Enter does')
    WIRING_COUNTS['switchlists'] = len(setting_lists)

    # 7. state members read but never written
    for obj in ('Pl', 'Ui'):
        reads = {}
        for m in re.finditer(r'\$script:' + obj + r'\.([A-Za-z0-9]+)', code):
            reads.setdefault(m.group(1), code[:m.start()].count('\n') + 1)
        writes = set(re.findall(r'\$script:' + obj + r'\.([A-Za-z0-9]+)\s*(?:=(?!=)|\+\+|\+=)', code))
        writes |= set(re.findall(r"\$script:" + obj + r"\[['\"]?([A-Za-z]+)", code))
        init = re.search(r'\$script:' + obj + r'\s*=\s*@\{(.*?)\n\s*\}', code, re.S)
        if init:
            writes |= set(re.findall(r'(?m)(?:^|;)\s*([A-Za-z0-9]+)\s*=', init.group(1)))
        for k, line in sorted(reads.items()):
            if k not in writes and k not in ('Count', 'Keys', 'Values', 'Contains', 'ContainsKey', 'Remove'):
                add(line, '$script:%s.%s is read but never assigned' % (obj, k))

    # 8-10. cmdlets that must only be used inside one wrapper function
    spans = []

    def fspans(node):
        if node.type == 'function_statement':
            nn = next((c for c in node.children if c.type == 'function_name'), None)
            if nn is not None:
                spans.append((node.start_byte, node.end_byte, nn.text.decode().lower()))
        for c in node.children:
            fspans(c)
    fspans(root)

    def owner(pos):
        best = None
        for a, b, name in spans:
            if a <= pos < b and (best is None or a > best[0]):
                best = (a, name)
        return best[1] if best else None
    only_in = [
        (r'\bConvertFrom-Json\b', {'convertfrom-pljson'}, 'ConvertFrom-Json outside ConvertFrom-PlJson (PS7 date coercion)'),
        (r'\bConvertTo-Json\b', {'convertto-pljson'}, 'ConvertTo-Json outside ConvertTo-PlJson'),
        (r'\bStop-Service\b', {'set-plservicestate'}, 'Stop-Service outside Set-PlServiceState (dependent services are not logged)'),
        (r'\b(?:Export-Csv|ConvertTo-Csv)\b', {'export-plcsv'}, 'CSV written outside Export-PlCsv (cells would not be made safe for a spreadsheet)'),
    ]
    for pat, allowed, why in only_in:
        for m in re.finditer(pat, bare):
            if owner(m.start()) not in allowed:
                add(bare[:m.start()].count('\n') + 1, why)

    # 19. the inventory feeds table must say exactly which collector can tag which check. Re-check reads only
    # the collectors a check is listed under, and a collector that fails marks only the checks listed under it:
    # a check missing from the table would be re-checked against nothing and reported as passing.
    fm = re.search(r'\$script:PlInvFeeds\s*=\s*\[ordered\]@\{(.*?)\n\}', code, re.S)
    cat_path = pathlib.Path(__file__).resolve().parent.parent / 'gen' / 'catalog.json'
    if fm and cat_path.exists():
        import json as _json
        post = {c['id'] for c in _json.loads(cat_path.read_text(encoding='utf-8'))['checks'] if c.get('stage') == 'Post'}
        feeds = {}
        for km in re.finditer(r"(?m)^\s*(\w+)\s*=\s*@\(([^)]*)\)", fm.group(1)):
            feeds[km.group(1)] = set(re.findall(r"'([^']+)'", km.group(2)))
        bodies = {name: (a, b) for a, b, name in spans}
        collectors = {('get-plinv' + k.lower()): k for k in feeds}

        def ids_of(name, seen):
            if name in seen or name not in bodies:
                return set()
            seen.add(name)
            a, b = bodies[name]
            body = bare[a:b]
            # Literals and calls are read from the text with comments and strings blanked, so a help text
            # that names a function or a check adds nothing.
            out = set()
            for lm in re.finditer(r"'( +)'", body):
                lit = code[a + lm.start(1):a + lm.end(1)]
                if lit in post:
                    out.add(lit)
            for callee in set(re.findall(r'(?<![\w-])([A-Za-z]+-Pl\w+)', body)):
                c = callee.lower()
                if c != name and c not in collectors:
                    out |= ids_of(c, seen)
            return out
        fline = code[:fm.start()].count('\n') + 1
        for fn, key in sorted(collectors.items()):
            if fn not in bodies:
                add(fline, 'PlInvFeeds lists %s but there is no function %s' % (key, fn))
                continue
            real = ids_of(fn, set())
            if real != feeds[key]:
                add(fline, 'PlInvFeeds[%s] is %s but the collector can tag %s' % (key, sorted(feeds[key]), sorted(real)))
        # The places of the Hiding part name their checks the same way: a place that fails, or whose key could
        # not be read, marks only those (Get-PlInvHiding, Invoke-PlReadFor), so each must list every check its
        # body can tag (1.24.2: RA-RMM, tagged by Measure-PlInvItem, was missing from eight).
        hb = bodies.get('get-plinvhiding')
        if hb:
            places = 0
            for pm in re.finditer(r"@\{ Name = '([^']+)'; Ids = @\(([^)]*)\); Body = \{ ([A-Za-z]+-Pl\w+) \} \}", code[hb[0]:hb[1]]):
                places += 1
                listed = set(re.findall(r"'([^']+)'", pm.group(2)))
                real = ids_of(pm.group(3).lower(), set())
                if listed != real:
                    add(code[:hb[0] + pm.start()].count('\n') + 1, 'Get-PlInvHiding: the place %r lists %s but %s can tag %s' % (pm.group(1), sorted(listed), pm.group(3), sorted(real)))
            if places == 0:
                add(code[:hb[0]].count('\n') + 1, 'Get-PlInvHiding: no places found to compare with what they can tag')
            WIRING_COUNTS['hidingplaces'] = places
        fed = set().union(*feeds.values()) if feeds else set()
        if fed != post:
            add(fline, 'inventory checks without a collector in PlInvFeeds: %s; listed but not inventory checks: %s' % (sorted(post - fed), sorted(fed - post)))
        WIRING_COUNTS['feeds'] = len(feeds)
    elif not fm:
        add(1, 'the $script:PlInvFeeds table was not found')

    # 9. dead functions: the name must appear somewhere besides its own definition
    lower = code.lower()
    for name, (params, line) in funcs.items():
        if len(re.findall(r'(?<![\w-])' + re.escape(name) + r'(?![\w-])', lower)) < 2:
            add(line, 'function %s is defined but never referenced' % name)

    # 20. a variable that PowerShell reserves is never written. $HOME, $PID, $Host and the like are read-only or
    # constant: an assignment, or a foreach over one, parses and then stops the function when it runs.
    reserved = 'home|pid|host|pshome|shellid|true|false|executioncontext|psversiontable|psculture|psuiculture|psedition|error|iswindows|islinux|ismacos|iscoreclr'
    for m in re.finditer(r'(?i)(?<![\w:$])\$(' + reserved + r')\s*(?:[-+*/]?=(?!=)|\+\+|--)', bare):
        add(bare[:m.start()].count('\n') + 1, '$%s is reserved by PowerShell and cannot be assigned; use another name' % m.group(1))
    for m in re.finditer(r'(?i)\bforeach\s*\(\s*\$(' + reserved + r')\s+in\b', bare):
        add(bare[:m.start()].count('\n') + 1, 'foreach over $%s assigns a variable that PowerShell reserves; use another name' % m.group(1))

    # 21. every WMI call has a time limit. Without -OperationTimeoutSec a provider that stops answering (a broken
    # antivirus product in SecurityCenter2, a stuck BitLocker provider) holds the scan with no end.
    for m in re.finditer(r'\b(?:Get-CimInstance|Invoke-CimMethod|Remove-CimInstance)\b', bare):
        end = bare.find('\n', m.end())
        if end < 0:
            end = len(bare)
        if '-OperationTimeoutSec' not in bare[m.end():end]:
            add(bare[:m.start()].count('\n') + 1, '%s without -OperationTimeoutSec: a WMI provider that stops answering would hold the scan' % m.group(0))

    # 11. hex literals that do not fit in a positive Int32
    for m in re.finditer(r'(?<![\w.])0x([0-9A-Fa-f]+)(?![0-9A-Fa-fLl\w])', bare):
        if int(m.group(1), 16) >= 0x80000000:
            add(bare[:m.start()].count('\n') + 1, 'hex literal 0x%s is a negative Int32 in PowerShell; use [long] with a decimal value' % m.group(1))

    # 12. ATT&CK IDs
    db = pathlib.Path(__file__).resolve().parent / 'attack_enterprise.json'
    if db.exists():
        import json
        active = json.loads(db.read_text(encoding='ascii'))['techniques']
        for m in re.finditer(r'(?<![\w.])(T1\d{3}(?:\.\d{3})?)(?![\d])', code):
            if m.group(1) not in active:
                add(code[:m.start()].count('\n') + 1, 'ATT&CK %s is revoked, deprecated or unknown' % m.group(1))

    # 18. GUI and command line parity
    pm = re.search(r'\[CmdletBinding\([^)]*\)\]\s*param\((.*?)\n\)', code, re.S)
    script_params = set(re.findall(r'\$(\w+)', pm.group(1))) if pm else set()
    if 'SupportsShouldProcess' in (pm.group(0) if pm else ''):
        script_params |= {'Confirm', 'WhatIf'}
    if not script_params:
        add(1, 'parity: the script param block was not found')
    controls = set()
    for m in re.finditer(r"\$script:(Pl\w*Xaml)\s*=\s*@'\n(.*?)\n'@", code, re.S):
        if m.group(1) not in ('PlMainXaml', 'PlReviewXaml', 'PlItemXaml', 'PlAboutXaml', 'PlReportXaml'):
            continue
        for el in re.finditer(r'<(Button|CheckBox|DataGrid|ComboBox)\b[^>]*x:Name="(\w+)"', m.group(2)):
            if el.group(1) == 'Button' or el.group(2) in GUI_CLI:
                controls.add(el.group(2))
    for n in sorted(controls):
        if n not in GUI_CLI and n not in GUI_ONLY:
            add(1, 'parity: %s has no command-line form in GUI_CLI and is not a window-only convenience in GUI_ONLY' % n)
    for n, ps in sorted(GUI_CLI.items()):
        for q in ps:
            if q not in script_params:
                add(1, 'parity: %s maps to -%s, which is not a script parameter' % (n, q))
    WIRING_COUNTS['parity'] = len(controls)
    cmd_ids = set(re.findall(r"New-PlCommand -Id '(\w+)'", code)) | set(re.findall(r"\bId = '(\w+)'; Label = '", code))
    for i in sorted(cmd_ids):
        if i not in ITEM_CLI and i not in ITEM_ONLY:
            add(1, 'parity: the row command %s has no command-line form in ITEM_CLI and is not window-only in ITEM_ONLY' % i)
    for i in sorted((set(ITEM_CLI) | set(ITEM_ONLY)) - cmd_ids):
        add(1, 'parity: %s is listed as a row command but no row offers it' % i)
    for i, ps in sorted(ITEM_CLI.items()):
        for q in ps:
            if q not in script_params:
                add(1, 'parity: the row command %s maps to -%s, which is not a script parameter' % (i, q))
    WIRING_COUNTS['rowcmds'] = len(cmd_ids)

    # 16 / 17. build-specific rules
    if '--source' in flags or '--compact' in flags:
        comments = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == 'comment':
                comments.append(n)
            stack.extend(n.children)
        if '--source' in flags:
            for name, (params, line) in funcs.items():
                body = code.split('\n')[line:line + 3]
                if not (body and body[0].strip() == '<#' and len(body) > 1 and body[1].strip() == '.SYNOPSIS'):
                    add(line, 'function %s has no comment-based help (.SYNOPSIS) at the top of its body' % name)
        if '--compact' in flags:
            here = set()
            stack = [root]
            while stack:
                n = stack.pop()
                if n.child_count == 0 and n.type != 'comment' and n.start_point[0] != n.end_point[0]:
                    here.update(range(n.start_point[0] + 1, n.end_point[0] + 1))
                stack.extend(n.children)
            allowed = 0
            for c in sorted(comments, key=lambda n: n.start_byte):
                t = c.text.decode('ascii')
                if (c.start_byte == code.index('<#') and t.startswith('<#') and '.SYNOPSIS' in t) or t.startswith('# Production build:'):
                    allowed += 1
                    continue
                add(c.start_point[0] + 1, 'comment left in the production build: %r' % t[:60])
            if allowed != 2:
                add(1, 'production build must keep exactly the script help block and the build notice (found %d)' % allowed)
            head = code.index('#>') + 2
            for i, line in enumerate(code.split('\n')):
                if not line.strip() and i not in here and code[:head].count('\n') < i < code.count('\n'):
                    add(i + 1, 'blank line left in the production build')
                    break

    findings.sort()
    for line, msg in findings:
        print('%s:%d: %s' % (path.name, line, msg))
    print('pslint: %d functions, %d Pl calls checked, %d XAML names, %d buttons / %d jobs / %d message types wired, %d lists with a default action per row, %d lists of settings with a Hardened box, %d row commands each with a branch behind it, %d grids with side-effect tooltips, %d controls and %d row commands with a command-line form or listed as window-only, %d finding(s)' % (
        len(funcs), calls, len(names), WIRING_COUNTS.get('buttons', 0), WIRING_COUNTS.get('jobs', 0), WIRING_COUNTS.get('messages', 0), WIRING_COUNTS.get('rowlists', 0), WIRING_COUNTS.get('switchlists', 0), WIRING_COUNTS.get('commands', 0), WIRING_COUNTS.get('tipgrids', 0), WIRING_COUNTS.get('parity', 0), WIRING_COUNTS.get('rowcmds', 0), len(findings)))
    sys.exit(1 if findings else 0)


if __name__ == '__main__':
    main()
