#!/usr/bin/env python3
"""Builds tools/cmdlets_51.json: every cmdlet of Windows PowerShell 5.1 with its parameter names and aliases.

Read from Microsoft's own reference for 5.1 (github.com/MicrosoftDocs/PowerShell-Docs, folder reference/5.1,
licence CC BY 4.0 for the text): one Markdown file per cmdlet, with a "### -Name" heading per parameter and an
"Aliases:" line under it. Only the names are kept, which are facts; no text of the reference is copied.
tools/cmdletcheck.py reads the table.

    python3 -I tools/import_cmdlets.py <PowerShell-Docs>/reference/5.1 tools/cmdlets_51.json <commit id>

The input is data from outside: it is parsed line by line as text and nothing in it is executed.
"""
import json
import pathlib
import re
import sys


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    commit = sys.argv[3] if len(sys.argv) > 3 else ''
    cmdlets = {}
    for f in sorted(src.glob('*/*.md')):
        name = f.stem
        if not re.match(r'^[A-Za-z]+-[A-Za-z0-9]+$', name):
            continue
        params, aliases, cur, in_params, switches = [], {}, '', False, []
        for line in f.read_text(encoding='utf-8', errors='replace').splitlines():
            if line.startswith('## '):
                in_params = line.strip().upper() == '## PARAMETERS'
                cur = ''
                continue
            if not in_params:
                continue
            m = re.match(r'^### -([A-Za-z0-9_]+)\s*$', line)
            if m:
                cur = m.group(1)
                params.append(cur)
                continue
            m = re.match(r'^Aliases:\s*(.*)$', line)
            if m and cur:
                for a in re.split(r'[,\s]+', m.group(1).strip()):
                    if a:
                        aliases[a] = cur
            m = re.match(r'^Type:\s*(?:System\.Management\.Automation\.)?SwitchParameter\s*$', line)
            if m and cur:
                switches.append(cur)
        if params or f.parent.name:
            entry = {'m': f.parent.name, 'p': sorted(set(params))}
            if aliases:
                entry['a'] = aliases
            if switches:
                entry['s'] = sorted(set(switches))
            cmdlets[name] = entry
    model = {'about': 'Cmdlets of Windows PowerShell 5.1 with their parameter names, parameter aliases and switches, read from the reference/5.1 folder of '
                      'github.com/MicrosoftDocs/PowerShell-Docs. Names only. Written by tools/import_cmdlets.py; read by tools/cmdletcheck.py.',
             'source': 'https://github.com/MicrosoftDocs/PowerShell-Docs/tree/main/reference/5.1', 'commit': commit, 'cmdlets': cmdlets}
    out.write_text(json.dumps(model, separators=(',', ':'), sort_keys=True), encoding='ascii')
    print('%d cmdlets in %d modules, %d bytes -> %s' % (len(cmdlets), len({c['m'] for c in cmdlets.values()}), out.stat().st_size, out))


if __name__ == '__main__':
    main()
