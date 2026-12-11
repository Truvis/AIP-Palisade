#!/usr/bin/env python3
"""
One-off importer: turns the HardeningKitty finding lists for the Microsoft Security Baseline
(Windows 11 25H2, machine and user) into tools/msb_win11_25h2.json, the trimmed data file that
catalog_src.py reads. Run it only when updating the baseline:

    python3 tools/import_msb.py <path-to-HardeningKitty>/lists

HardeningKitty (https://github.com/scipag/HardeningKitty) is MIT-licensed; see docs/THIRD-PARTY-NOTICES.md.
The lists transcribe Microsoft's baseline. Values are re-checked against Microsoft documentation where
Palisade's curated checks cover the same setting (no conflicts as of the 25H2 list).
"""
import csv
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = [('machine', 'finding_list_msft_security_baseline_windows_11_25h2_machine.csv'),
         ('user', 'finding_list_msft_security_baseline_windows_11_25h2_user.csv')]
KEEP = ('ID', 'Category', 'Name', 'Method', 'MethodArgument', 'RegistryPath', 'RegistryItem',
        'DefaultValue', 'RecommendedValue', 'Operator', 'Severity')


def main():
    src = pathlib.Path(sys.argv[1])
    items = []
    for scope, name in FILES:
        for r in csv.DictReader(open(src / name, encoding='utf-8-sig')):
            it = {k: r[k].strip() for k in KEEP}
            it['Scope'] = scope
            items.append(it)
    out = {
        'baseline': 'Microsoft Security Baseline for Windows 11, version 25H2',
        'announcement': 'https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231',
        'transcription': 'https://github.com/scipag/HardeningKitty/tree/master/lists',
        'license': 'MIT (scip AG); see docs/THIRD-PARTY-NOTICES.md',
        'items': items,
    }
    dest = ROOT / 'tools' / 'msb_win11_25h2.json'
    dest.write_bytes((json.dumps(out, indent=0, ensure_ascii=True) + '\n').encode('ascii'))
    print('wrote', dest, len(items), 'items')


if __name__ == '__main__':
    main()
