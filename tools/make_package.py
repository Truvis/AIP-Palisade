#!/usr/bin/env python3
"""Builds the deployment package of Palisade: one folder and a ZIP of it, to install on a PC or hand to a
deployment tool.

    python tools/make_package.py --out D:/palisade-package [--ref HEAD]

Every file comes from the commit --ref names, through git, so the package holds the files of the repository byte
for byte, whatever the working tree holds. The package, Palisade-<version>/:

  Palisade.ps1             the production build (dist/Palisade.ps1)
  Palisade.Source.ps1      the commented build (dist/Palisade.Source.ps1)
  profiles/*.json          the built-in profiles as files to edit (dist/profiles)
  Palisade.ico             the logo, for the Start menu shortcut (gen/logo.json)
  Install-Palisade.ps1     installs it for every user (deploy/)
  Uninstall-Palisade.ps1   removes it again (deploy/)
  DEPLOY.md                how to install, deploy and remove it (deploy/)
  LICENSE, THIRD-PARTY-NOTICES.md
  SHA256SUMS               the SHA-256 of every file above, which the installer checks

The ZIP is reproducible: its entries are sorted and carry the time of the commit, so the same commit gives the
same bytes. The script prints the SHA-256 of the ZIP and of Palisade.ps1.
"""
import argparse
import base64
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def git(*args):
    return subprocess.run(['git', *args], cwd=ROOT, capture_output=True, check=True).stdout


def show(ref, path):
    try:
        return git('show', '%s:%s' % (ref, path))
    except subprocess.CalledProcessError:
        sys.exit('%s is not in %s' % (path, ref))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', required=True, help='folder to write Palisade-<version>/ and its ZIP to')
    ap.add_argument('--ref', default='HEAD', help='the commit to take the files from (default HEAD)')
    a = ap.parse_args()

    script = show(a.ref, 'dist/Palisade.ps1')
    m = re.search(rb"\$script:PlVersion = '([0-9]+(?:\.[0-9]+)+)'", script)
    if not m:
        sys.exit('dist/Palisade.ps1 does not say its version')
    version = m.group(1).decode('ascii')
    files = {
        'Palisade.ps1': script,
        'Palisade.Source.ps1': show(a.ref, 'dist/Palisade.Source.ps1'),
        'Palisade.ico': base64.b64decode(json.loads(show(a.ref, 'gen/logo.json'))['ico']),
        'Install-Palisade.ps1': show(a.ref, 'deploy/Install-Palisade.ps1'),
        'Uninstall-Palisade.ps1': show(a.ref, 'deploy/Uninstall-Palisade.ps1'),
        'DEPLOY.md': show(a.ref, 'deploy/DEPLOY.md'),
        'LICENSE': show(a.ref, 'LICENSE'),
        'THIRD-PARTY-NOTICES.md': show(a.ref, 'docs/THIRD-PARTY-NOTICES.md'),
    }
    profiles = [p for p in git('ls-tree', '--name-only', '%s:dist/profiles' % a.ref).decode('utf-8').split('\n') if p.endswith('.json')]
    if not profiles:
        sys.exit('dist/profiles holds no profile in %s' % a.ref)
    for p in profiles:
        files['profiles/' + p] = show(a.ref, 'dist/profiles/' + p)
    sums = ''.join('%s  %s\n' % (hashlib.sha256(files[n]).hexdigest(), n) for n in sorted(files))
    files['SHA256SUMS'] = sums.encode('ascii')

    name = 'Palisade-' + version
    out = pathlib.Path(a.out)
    folder = out / name
    if folder.exists():
        for p in sorted(folder.rglob('*'), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
    for n, data in files.items():
        p = folder / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    when = datetime.datetime.fromtimestamp(int(git('show', '-s', '--format=%ct', a.ref).decode().strip()), datetime.timezone.utc)
    stamp = (max(when.year, 1980), when.month, when.day, when.hour, when.minute, when.second // 2 * 2)
    zpath = out / (name + '.zip')
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(files):
            zi = zipfile.ZipInfo(name + '/' + n, date_time=stamp)
            zi.create_system = 0
            zi.external_attr = 0
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, files[n])
    zsha = hashlib.sha256(zpath.read_bytes()).hexdigest()
    commit = git('rev-parse', a.ref).decode().strip()
    print('package %s from %s: %d files, %s' % (name, commit[:12], len(files), folder))
    print('zip %s: %d bytes, sha256 %s' % (zpath, zpath.stat().st_size, zsha))
    print('Palisade.ps1 sha256 %s' % hashlib.sha256(script).hexdigest())


if __name__ == '__main__':
    main()
