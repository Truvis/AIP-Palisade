#!/usr/bin/env python3
"""Builds the test kit for a Windows 10 VM: one folder (and a ZIP of it) to copy into the VM and run there.

    python3 tools/make_vmkit.py --out D:/palisade-vmkit --pwsh PowerShell-7.4.22-win-x64.zip PowerShell-7.6.11-win-x64.zip

The kit holds:
  vm_test.ps1        the runner (tools/vm_test.ps1): run it in the VM as an administrator
  repo/              the files git tracks in this checkout: dist/Palisade.ps1, the tests, tools/vm_probe.ps1
  pwsh/              the PowerShell 7 ZIP files given, with SHA256SUMS; each is checked against the hashes.sha256
                     beside it when there is one (gh release download -p hashes.sha256), and must match
  Modules/Pester/    the newest Pester 5 installed on this PC, for vm_test.ps1 -Pester
  kit.json           the commit, the date and what the kit holds
  README.txt         the steps

The VM needs nothing else and no network. Read the results it gives back with tools/compare_vm.py.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

STEPS = """Palisade test kit for a Windows 10 VM

1. Copy this folder (or the ZIP, unpacked) into the VM, for example to C:\\palisade-vmkit.
2. Open Windows PowerShell as an administrator and run:

     powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\palisade-vmkit\\vm_test.ps1

   Add -BitsJob to make a suspended BITS job for the probes to read (removed at the end), and -Pester to run
   the test suites too (about 40 minutes in Windows PowerShell 5.1, 15 in each PowerShell 7).
3. Copy back the ZIP file it names at the end (on the desktop) and read it with

     python3 tools/compare_vm.py <that ZIP> --reference <a scan folder of a known PC>

Palisade only reads: no scan changes the VM. The kit unpacks its PowerShell 7 copies inside its own folder.
"""


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest().upper()


def published_hash(zip_path):
    """The hash of zip_path in a hashes.sha256 file beside it, or None when there is no such file."""
    sums = zip_path.parent / 'hashes.sha256'
    if not sums.exists():
        return None
    raw = sums.read_bytes()
    # The hashes.sha256 of the PowerShell releases is UTF-16 with a byte-order mark; read either.
    text = raw.decode('utf-16') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8-sig', errors='replace')
    for line in text.splitlines():
        m = re.match(r'^([0-9a-fA-F]{64})\s+\*?(.+)$', line.strip())
        if m and m.group(2).strip() == zip_path.name:
            return m.group(1).upper()
    return ''


def find_pester():
    """ModuleBase of the newest Pester 5 that Windows PowerShell sees."""
    cmd = ("Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -eq 5 } | "
           "Sort-Object Version -Descending | Select-Object -First 1 -ExpandProperty ModuleBase")
    r = subprocess.run(['powershell.exe', '-NoProfile', '-Command', cmd], capture_output=True, text=True)
    p = r.stdout.strip()
    return pathlib.Path(p) if p else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', required=True, help='the kit folder to write (must not exist, or be empty)')
    ap.add_argument('--pwsh', nargs='*', default=[], help='PowerShell-<version>-win-x64.zip files to carry')
    ap.add_argument('--pester', help='Pester module folder to carry (default: the newest Pester 5 installed)')
    ap.add_argument('--no-zip', action='store_true', help='do not also write <out>.zip')
    a = ap.parse_args()

    out = pathlib.Path(a.out).resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit('%s is not empty' % out)
    if ROOT in out.parents or out == ROOT:
        sys.exit('write the kit outside the repository')
    dist = ROOT / 'dist' / 'Palisade.ps1'
    if not dist.exists():
        sys.exit('build first: python3 tools/build.py')

    # The repository as git tracks it, so nothing local (.venv, reports) goes into the kit.
    files = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, capture_output=True, check=True).stdout.decode('utf-8').split('\0')
    files = [f for f in files if f]
    for f in files:
        src = ROOT / f
        if not src.is_file():
            continue
        dst = out / 'repo' / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    shutil.copy2(ROOT / 'tools' / 'vm_test.ps1', out / 'vm_test.ps1')

    pw = out / 'pwsh'
    pw.mkdir(parents=True, exist_ok=True)
    sums, versions = [], []
    for z in a.pwsh:
        zp = pathlib.Path(z).resolve()
        if not re.match(r'^PowerShell-[\d.]+-win-x64\.zip$', zp.name):
            sys.exit('%s: not a PowerShell-<version>-win-x64.zip file' % zp.name)
        got = sha256(zp)
        want = published_hash(zp)
        if want == '':
            sys.exit('%s is not in the hashes.sha256 beside it' % zp.name)
        if want is not None and want != got:
            sys.exit('%s: SHA-256 %s, but hashes.sha256 says %s' % (zp.name, got, want))
        shutil.copy2(zp, pw / zp.name)
        sums.append('%s  %s' % (got, zp.name))
        versions.append({'file': zp.name, 'sha256': got, 'checkedAgainstPublished': want is not None})
    (pw / 'SHA256SUMS').write_bytes(('\n'.join(sums) + '\n').encode('utf-8'))

    pester = pathlib.Path(a.pester) if a.pester else find_pester()
    pester_version = None
    if pester and (pester / 'Pester.psd1').exists():
        pester_version = pester.name
        shutil.copytree(pester, out / 'Modules' / 'Pester' / pester.name)
    else:
        print('no Pester 5 found: the kit cannot run -Pester')

    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    kit = {'commit': commit, 'uncommittedChanges': dirty, 'made': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
           'files': len(files), 'pwsh': versions, 'pester': pester_version}
    (out / 'kit.json').write_bytes(json.dumps(kit, indent=2).encode('utf-8'))
    (out / 'README.txt').write_bytes(STEPS.replace('\n', '\r\n').encode('utf-8'))

    print('kit: %s (%d repository files, PowerShell %s, Pester %s)%s' % (
        out, len(files), ', '.join(v['file'][11:-12] for v in versions) or 'none', pester_version or 'none',
        '; WARNING: the checkout has uncommitted changes, which the kit carries' if dirty else ''))
    if not a.no_zip:
        z = shutil.make_archive(str(out), 'zip', root_dir=out)
        print('zip: %s (%.0f MB)' % (z, pathlib.Path(z).stat().st_size / 1e6))


if __name__ == '__main__':
    main()
