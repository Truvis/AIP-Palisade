#!/usr/bin/env python3
"""Builds tools/net_api.json: the public API of the .NET types Palisade calls, as names, for tools/netcheck.py.

Palisade has to run on Windows PowerShell 5.1, which is .NET Framework 4.8. A type or an overload that only
the .NET of PowerShell 7 has parses and passes every other check, and then fails on the first PC that runs it.
The table is built from reference sources Microsoft publishes (MIT licence):

  github.com/dotnet/standard, branch release/2.0.0, netstandard/ref   .NET Standard 2.0, every member of which
                                                                     .NET Framework 4.7.2 and later has
  github.com/dotnet/corefx, branch release/3.1, src/<package>/ref     the Windows-only packages that carry the
                                                                     registry, access control, Windows
                                                                     principals, the event log and WMI

A member that is in the table exists in .NET Framework 4.8 [the definition of .NET Standard 2.0; for the
Windows-only packages an inference: they were ported from the Framework]. A member that is not in the table may
still exist there: tools/netcheck.py reports it, and the answer is recorded in its list of verified extras.

    python3 -I tools/import_net_api.py <netstandard/ref folder> <corefx/src folder> tools/net_api.json

The input is data from outside: it is parsed line by line as text and nothing in it is executed.
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import import_wpf_api as base  # noqa: E402

STANDARD = ['mscorlib.cs', 'System.cs', 'System.Core.cs', 'System.Xml.cs', 'System.Xml.Linq.cs', 'System.Numerics.cs', 'System.Net.Http.cs',
            'System.IO.Compression.cs', 'System.IO.Compression.FileSystem.cs', 'System.Runtime.Serialization.cs', 'System.ValueTuple.cs',
            'System.Runtime.InteropServices.RuntimeInformation.cs']
WINDOWS = ['Microsoft.Win32.Registry', 'System.Security.AccessControl', 'System.Security.Principal.Windows', 'System.IO.FileSystem.AccessControl',
           'System.Diagnostics.EventLog', 'System.Management', 'System.ServiceProcess.ServiceController']
# Namespaces a PowerShell script reaches for; the rest of .NET Standard (data, serialization, web) is left out to keep the table small.
KEEP = ('System', 'System.IO', 'System.IO.Compression', 'System.Text', 'System.Text.RegularExpressions', 'System.Collections', 'System.Collections.Generic',
        'System.Collections.Specialized', 'System.Collections.ObjectModel', 'System.Collections.Concurrent', 'System.Diagnostics', 'System.Diagnostics.Eventing.Reader',
        'System.Globalization', 'System.Threading', 'System.Threading.Tasks', 'System.Security', 'System.Security.Cryptography',
        'System.Security.Cryptography.X509Certificates', 'System.Security.Principal', 'System.Security.AccessControl', 'System.Net', 'System.Net.Sockets',
        'System.Net.NetworkInformation', 'System.Linq', 'System.Xml', 'System.Xml.Linq', 'System.Runtime.InteropServices', 'System.Reflection',
        'System.ComponentModel', 'System.Management', 'System.ServiceProcess', 'System.Numerics', 'Microsoft.Win32', 'Microsoft.Win32.SafeHandles')


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    std, win, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
    types = {}
    for f in STANDARD:
        base.parse_file(std / f, types)
    for pkg in WINDOWS:
        for f in sorted((win / pkg / 'ref').glob('*.cs')):
            base.parse_file(f, types)
    interfaces = {n for n, t in types.items() if t['k'] == 'interface'}
    kept = {}
    for n, t in sorted(types.items()):
        ns = n.rsplit('.', 1)[0] if '.' in n else ''
        outer = ns
        while outer and outer not in KEEP and outer in types:
            outer = outer.rsplit('.', 1)[0] if '.' in outer else ''      # a nested type: go by the namespace of its outer type
        if outer not in KEEP:
            continue
        bases = t.pop('bases', [])
        if t['k'] == 'class':
            b = next((x for x in bases if x not in interfaces and not re.match(r'^(?:[\w.]+\.)?I[A-Z]\w*$', x)), '')
            if b:
                t['b'] = b
        if bases:
            t['i'] = [x for x in bases if x != t.get('b')]
        for k in ('e', 'se', 'dp'):
            if k in t:
                t[k] = sorted(set(t[k]))
        t.pop('ap', None)
        kept[n] = t
    model = {
        'about': 'Public API of the .NET types a PowerShell script uses, as names only: .NET Standard 2.0 (github.com/dotnet/standard, release/2.0.0) '
                 'and the Windows-only packages of github.com/dotnet/corefx (release/3.1), both MIT licence. Written by tools/import_net_api.py; '
                 'read by tools/netcheck.py.',
        'sources': {'standard': 'https://github.com/dotnet/standard/tree/release/2.0.0/netstandard/ref', 'windows': 'https://github.com/dotnet/corefx/tree/release/3.1/src'},
        'types': kept,
    }
    out.write_text(json.dumps(model, separators=(',', ':')), encoding='ascii')
    print('%d types kept of %d, %d bytes -> %s' % (len(kept), len(types), out.stat().st_size, out))


if __name__ == '__main__':
    main()
