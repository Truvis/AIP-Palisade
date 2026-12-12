#!/usr/bin/env python3
"""
Writes the risk catalog (docs/Palisade-RiskCatalog.md and .csv) from gen/catalog.json.
Same content and layout as `Palisade.ps1 -ListChecks -Format Markdown|Csv`, for reading
without running PowerShell. Then writes docs/WINDOWS10-APPLICABILITY.md (tools/export_applicability.py).
"""
import csv
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSION = re.search(r"\$script:PlVersion = '([^']+)'", (ROOT / 'src' / '00_header.ps1').read_text()).group(1)


def cell(t):
    return str(t if t is not None else '').replace('|', '\\|').replace('\r\n', '<br>').replace('\n', '<br>')


def main():
    cat = json.loads((ROOT / 'gen' / 'catalog.json').read_text(encoding='ascii'))
    checks = cat['checks']
    out = ROOT / 'docs'
    out.mkdir(exist_ok=True)
    names = {c['id']: c['name'] for c in cat['categories']}

    md = ['# Palisade risk catalog', '',
          'Palisade %s. %d checks across %d categories. Severity reflects the risk of the insecure state; '
          'Impact reflects the likelihood that the recommended setting breaks something. Technique IDs are validated '
          'against MITRE Enterprise ATT&CK v%s.' % (VERSION, len(checks), len(cat['categories']), cat['attackVersion']),
          '', '| Category | Checks |', '|---|---|']
    for c in cat['categories']:
        md.append('| %s | %d |' % (c['name'], sum(1 for k in checks if k['cat'] == c['id'])))
    for c in cat['categories']:
        group = [k for k in checks if k['cat'] == c['id']]
        md += ['', '## ' + c['name'], '', '| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |', '|---|---|---|---|---|---|---|---|']
        for k in group:
            md.append('| %s | %s | %s | %s | %s | %s | %s | %s |' % (
                k['id'], k['sev'], cell(k['title']), ', '.join(k.get('attack', [])), cell(k['recText']),
                cell(k['defText']), k.get('impact', ''), ', '.join(k.get('profiles', []))))
        for k in group:
            md += ['', '### %s - %s' % (k['id'], k['title']), '', '**Risk.** ' + k['risk'], '']
            if k.get('does'):
                md += ['**What it does.** ' + k['does'], '']
            if k.get('effects'):
                how = {'VERIFIED': 'verified', 'INFERENCE': 'inferred'}[k['effBasis']]
                md += ['**Side effects (%s).** %s' % (how, k['effects']), '']
                if k.get('effRefs'):
                    md += ['- ' + u for u in k['effRefs']] + ['']
            if k.get('impactNote'):
                md += ['**Impact (%s).** %s' % (k.get('impact', ''), k['impactNote']), '']
            if k.get('toggle'):
                md += ['**Quick toggle:** ' + k['toggle'], '']
            if k.get('attack'):
                md += ['**ATT&CK:** ' + '; '.join('%s %s' % (a, cat['attackNames'].get(a, '')) for a in k['attack']), '']
            md.append('**Basis:** ' + k.get('basis', ''))
            md += ['- ' + u for u in k.get('refs', [])]
    (out / 'Palisade-RiskCatalog.md').write_bytes(('\n'.join(md) + '\n').encode('utf-8'))

    with open(out / 'Palisade-RiskCatalog.csv', 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f)
        w.writerow(['Id', 'Category', 'Title', 'Severity', 'Attack', 'Risk', 'Recommendation', 'WindowsDefault', 'Impact',
                    'ImpactNote', 'Profiles', 'QuickToggle', 'RestartRequired', 'Basis', 'References',
                    'Does', 'SideEffects', 'SideEffectBasis', 'SideEffectSources'])
        for k in checks:
            w.writerow([k['id'], names[k['cat']], k['title'], k['sev'], ' '.join(k.get('attack', [])), k['risk'], k['recText'],
                        k['defText'], k.get('impact', ''), k.get('impactNote', ''), ' '.join(k.get('profiles', [])),
                        k.get('toggle', ''), k.get('reboot', False), k.get('basis', ''), ' '.join(k.get('refs', [])),
                        k.get('does', ''), k.get('effects', ''), k.get('effBasis', ''), ' '.join(k.get('effRefs', []))])
    print('wrote docs/Palisade-RiskCatalog.md and .csv (%d checks)' % len(checks))
    import export_applicability
    export_applicability.main()


if __name__ == '__main__':
    main()
