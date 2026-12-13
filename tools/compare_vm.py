#!/usr/bin/env python3
"""Reads the results of tools/vm_test.ps1 from a test VM and says what went wrong.

    python3 tools/compare_vm.py palisade-vmtest-WIN1607-14393-20261213-101500.zip
    python3 tools/compare_vm.py <results ZIP or folder> --reference <folder with a Palisade JSON report>

A problem is something Palisade got wrong on that VM, and makes the exit code 1:
  - a check with status Error, or an N/A without a reason;
  - two PowerShells of the same VM giving a check a different status (the scans run minutes apart, so a value
    such as the signature age may differ; a status may not);
  - a scan that did not finish (no report, or an exit code other than 0, 1 or 2);
  - in the engine probe of a PowerShell 7: a firewall value read as a number, a CDXML module loaded through
    the compatibility layer, the system mitigations not read where Windows PowerShell reads them, another
    count of BITS jobs than Windows PowerShell's, or a BITS job without its files;
  - a failed Pester test.
What PowerShell 7 does by itself (the default probe) is reported, not judged: on Windows 10 before 1809 its
firewall values are expected to be numbers, which is what Palisade has to cope with.
With --reference, every check whose status differs from the reference PC is listed with the VM's reason,
for a person to read: most are the release or edition of the VM.
"""
import argparse
import collections
import json
import pathlib
import re
import sys
import tempfile
import zipfile


def load_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding='utf-8-sig'))


def report_rows(folder):
    """The check rows of the Palisade JSON report in folder, or None."""
    reports = sorted(pathlib.Path(folder).glob('Palisade-*.json'))
    if not reports:
        return None
    j = load_json(reports[-1])
    for k in ('checks', 'Checks', 'results', 'Results'):
        if k in j:
            return {(r.get('Id') or r.get('id')): r for r in j[k]}
    return None


def st(r):
    return r.get('Status') or r.get('status')


def cur(r):
    return str(r.get('Current') or r.get('current') or '')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('results', help='the ZIP file vm_test.ps1 wrote, or its folder')
    ap.add_argument('--reference', help='a folder with the Palisade JSON report of a known PC')
    a = ap.parse_args()

    src = pathlib.Path(a.results)
    tmp = None
    if src.suffix.lower() == '.zip':
        tmp = tempfile.TemporaryDirectory()
        with zipfile.ZipFile(src) as z:
            for n in z.namelist():
                if n.startswith('/') or '..' in pathlib.PurePosixPath(n.replace('\\', '/')).parts:
                    sys.exit('unsafe path in the ZIP: ' + n)
            z.extractall(tmp.name)
        src = pathlib.Path(tmp.name)
    problems = []

    facts = load_json(src / 'facts.json')
    print('VM: %s, %s (%s), build %s.%s, release %s; .NET Framework release %s; Windows PowerShell %s' % (
        facts.get('Computer'), facts.get('Caption'), facts.get('EditionID'), facts.get('Build'), facts.get('Ubr'),
        facts.get('DisplayVersion') or facts.get('ReleaseId'), facts.get('NetFrameworkRelease'), facts.get('WindowsPowerShell')))
    d = facts.get('Defender')
    print('Defender: %s' % (d if isinstance(d, str) else ', '.join('%s %s' % kv for kv in d.items())))
    for m in facts.get('Modules') or []:
        if m.get('Present'):
            print('  module %-34s %-8s %-9s editions: %s' % (m['Name'], m.get('Version'), m.get('Type'), m.get('CompatiblePSEditions') or '(none declared)'))
        else:
            print('  module %-34s not on this VM' % m['Name'])

    # Scans
    runs = {r['Shell']: r for r in (load_json(src / 'scans.json') if (src / 'scans.json').exists() else [])}
    scans = {}
    for d in sorted(src.glob('scan-*')):
        if not d.is_dir():
            continue
        label = d.name[5:]
        rows = report_rows(d)
        code = runs.get(label, {}).get('ExitCode')
        if rows is None:
            problems.append('%s: the scan wrote no report (exit code %s)' % (label, code))
            continue
        if code not in (0, 1, 2, None):
            problems.append('%s: the scan ended with exit code %s' % (label, code))
        scans[label] = rows
        print('\nscan %s: %d checks, %s s, exit %s; %s' % (label, len(rows), runs.get(label, {}).get('Seconds'), code,
              dict(collections.Counter(st(r) for r in rows.values()))))
        for i, r in sorted(rows.items()):
            if st(r) == 'Error':
                problems.append('%s: %s is Error: %s' % (label, i, cur(r)[:200]))
            if st(r) == 'N/A' and not cur(r).strip():
                problems.append('%s: %s is N/A without a reason' % (label, i))
    base = scans.get('ps51')
    for label, rows in scans.items():
        if label == 'ps51' or base is None:
            continue
        for i in sorted(set(base) | set(rows)):
            if i not in rows or i not in base:
                problems.append('%s: %s is only in one of ps51 and %s' % (label, i, label))
            elif st(base[i]) != st(rows[i]):
                problems.append('%s: %s is %s, in ps51 %s (%s | %s)' % (label, i, st(rows[i]), st(base[i]), cur(rows[i])[:100], cur(base[i])[:100]))

    # Probes
    probes = {p.stem[6:]: load_json(p) for p in sorted(src.glob('probe-*.json'))}
    p51 = (probes.get('ps51') or {}).get('Default') or {}
    mit51 = p51.get('Mitigation')
    bits51 = ((probes.get('ps51') or {}).get('Engine') or {}).get('BitsRows')
    for label, p in probes.items():
        print('\nprobe %s (PowerShell %s %s)' % (label, p.get('PowerShell'), p.get('Edition')))
        dflt, eng = p.get('Default') or {}, p.get('Engine') or {}
        if isinstance(dflt, dict):
            for n, o in dflt.items():
                if isinstance(o, dict) and 'Loaded' in o:
                    print('  by itself  %-20s %s' % (n, ('through the compatibility layer' if o.get('ThroughCompatLayer') else 'natively') + ' %s ms' % o.get('Ms')
                                                      if o.get('Loaded') else 'did not load: ' + str(o.get('Error'))[:140]))
            print('  by itself  firewall Public: %s' % dflt.get('FirewallPublic'))
            print('  by itself  mitigations: %s; BITS: %s; compatibility sessions %s' % (dflt.get('Mitigation'), str(dflt.get('Bits'))[:200], dflt.get('CompatSessions')))
        if not isinstance(eng, dict):
            problems.append('%s: the engine probe did not run: %s' % (label, str(eng)[:300]))
            continue
        if eng.get('EngineError'):
            problems.append('%s: Palisade did not load: %s' % (label, eng['EngineError']))
            continue
        for k in ('FwEnabled', 'FwDefaultInboundAction', 'FwLogBlocked'):
            v = str(eng.get(k))
            print('  Palisade   %s: %s' % (k, v))
            if re.search(r'effective \d+$', v) or re.search(r'local \d+;', v):
                problems.append('%s: Palisade read %s as a number: %s' % (label, k, v))
        for n, v in (eng.get('Modules') or {}).items():
            if p.get('Edition') == 'Core' and 'remoteIpMoProxy' in str(v):
                problems.append('%s: %s was loaded through the compatibility layer: %s' % (label, n, v))
        print('  Palisade   mitigations: %s; check: %s' % (eng.get('Mitigation'), eng.get('MitigationCheck')))
        if isinstance(mit51, dict) and eng.get('Mitigation') != mit51:
            problems.append('%s: Palisade read the mitigations as %s, Windows PowerShell as %s' % (label, eng.get('Mitigation'), mit51))
        print('  Palisade   BITS rows: %s %s; compatibility sessions %s' % (eng.get('BitsRows'), eng.get('BitsFirst') or '', eng.get('CompatSessions')))
        for b in eng.get('BitsFirst') or []:
            if 'Files:  -> ' in str(b):
                problems.append('%s: Palisade read a BITS job without its files (a job read through the compatibility layer): %s' % (label, str(b)[:160]))
        if isinstance(bits51, int) and eng.get('BitsRows') != bits51:
            problems.append('%s: Palisade listed %s BITS jobs, %s in Windows PowerShell' % (label, eng.get('BitsRows'), bits51))

    # Pester
    for f in sorted(src.glob('pester-*.txt')):
        lines = f.read_text(encoding='utf-8-sig').splitlines()
        print('\n' + (lines[0] if lines else f.name + ': empty'))
        for i, l in enumerate(lines):
            if l.startswith('FAILED:'):
                problems.append('%s: %s %s' % (f.stem, l, lines[i + 1].strip()[:200] if i + 1 < len(lines) else ''))

    if a.reference and base is not None:
        ref = report_rows(a.reference)
        if ref is None:
            sys.exit('no Palisade JSON report in ' + a.reference)
        diff = [(i, st(ref[i]), st(base[i]), cur(base[i])) for i in sorted(set(ref) & set(base)) if st(ref[i]) != st(base[i])]
        print('\nps51 against the reference: %d checks with another status' % len(diff))
        by = collections.Counter((r, v) for _, r, v, _ in diff)
        for (r, v), n in sorted(by.items(), key=lambda x: -x[1]):
            print('  %3d  %s -> %s' % (n, r, v))
        for i, r, v, c in diff:
            print('  %-22s %-5s -> %-5s %s' % (i, r, v, c[:150]))

    print('\n%d problem(s)' % len(problems))
    for p in problems:
        print('PROBLEM ' + p)
    if tmp:
        tmp.cleanup()
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()
