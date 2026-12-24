#!/usr/bin/env python3
"""
The .NET types and members Palisade calls, checked against the API that Windows PowerShell 5.1 has.

PowerShell binds a .NET member when the line runs. A type that does not exist, a misspelt method, or an overload
that only the .NET of PowerShell 7 has (String.Contains with a StringComparison, File.Move with overwrite,
Path.Join) parses, passes the tree-sitter checks, and fails on the PC. This tool reads every .NET reference in
src/*.ps1 from the syntax tree and looks it up in two tables of names:

  tools/net_api.json   .NET Standard 2.0 plus the Windows-only packages (see tools/import_net_api.py)
  tools/wpf_api.json   WPF as of .NET Core 3.0, the port of the WPF of .NET Framework 4.8 (tools/import_wpf_api.py)

Rules:
  N1  every type in [brackets], after New-Object and in a cast exists (PowerShell's short names included)
  N2  every static member [Type]::Name exists: a method with that number of arguments, a property, a field or
      an enum value; [Type]::new(...) and New-Object Type ... fit a constructor
  N3  a member used on a value whose type is known exists on that type, with that number of arguments. Known
      are: a parameter declared with a type, a value cast to a type, a text in quotes, and a variable that is
      assigned once, from New-Object or ::new
  N4  every method called on a value of unknown type exists on at least one type of the tables, with that number
      of arguments (a misspelt method name exists nowhere)

What is not in the tables and is right all the same is listed in EXTRA below, each with where it comes from.

    python3 tools/netcheck.py              # check src/*.ps1, exit 1 on any finding
    python3 tools/netcheck.py --selftest   # each rule on a seeded defect and its clean twin
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compact  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
NET = json.loads((ROOT / 'tools' / 'net_api.json').read_text(encoding='ascii'))['types']
WPF = json.loads((ROOT / 'tools' / 'wpf_api.json').read_text(encoding='ascii'))['types']
TYPES = dict(WPF)
TYPES.update(NET)

# PowerShell's own short names for types (about_Type_Accelerators), as far as the script uses any.
ACCEL = {
    'string': 'System.String', 'int': 'System.Int32', 'int32': 'System.Int32', 'long': 'System.Int64', 'int64': 'System.Int64', 'bool': 'System.Boolean',
    'byte': 'System.Byte', 'char': 'System.Char', 'double': 'System.Double', 'single': 'System.Single', 'float': 'System.Single', 'decimal': 'System.Decimal',
    'object': 'System.Object', 'array': 'System.Array', 'hashtable': 'System.Collections.Hashtable', 'datetime': 'System.DateTime', 'timespan': 'System.TimeSpan',
    'guid': 'System.Guid', 'regex': 'System.Text.RegularExpressions.Regex', 'version': 'System.Version', 'uri': 'System.Uri', 'type': 'System.Type',
    'void': 'System.Void', 'uint32': 'System.UInt32', 'uint64': 'System.UInt64', 'int16': 'System.Int16', 'uint16': 'System.UInt16', 'sbyte': 'System.SByte',
    'cultureinfo': 'System.Globalization.CultureInfo', 'ipaddress': 'System.Net.IPAddress', 'math': 'System.Math', 'environment': 'System.Environment',
    'convert': 'System.Convert', 'enum': 'System.Enum', 'console': 'System.Console', 'bitconverter': 'System.BitConverter', 'intptr': 'System.IntPtr',
    'stringcomparison': 'System.StringComparison', 'stringcomparer': 'System.StringComparer', 'platformid': 'System.PlatformID', 'exception': 'System.Exception',
    'xml': 'System.Xml.XmlDocument', 'activator': 'System.Activator', 'gc': 'System.GC', 'char[]': 'System.Char', 'nullable': 'System.Nullable',
}
# Types that belong to PowerShell itself or to its language, which no table here describes.
PS_ONLY = {'pscustomobject', 'psobject', 'ordered', 'switch', 'scriptblock', 'ref', 'cmdletbinding', 'parameter', 'validateset', 'alias', 'outputtype',
           'validatenotnullorempty', 'validaterange', 'validatepattern', 'allownull', 'allowemptystring', 'allowemptycollection', 'wmi', 'wmiclass', 'adsi',
           'securestring', 'pscredential', 'runspacefactory', 'powershell', 'initialsessionstate', 'psmoduleinfo', 'errorrecord', 'semver', 'mailaddress'}
PS_PREFIXES = ('System.Management.Automation.', 'Microsoft.PowerShell.', 'Microsoft.Management.Infrastructure.', 'Newtonsoft.Json.')

# Right, and not in the tables. Every entry says where it is from; [VERIFIED] was read on Microsoft Learn on the date given.
EXTRA_TYPES = {
    'System.Security.SecureString': 'System.Security.SecureString, .NET Framework 2.0 and later [INFERENCE: long-standing type; not in .NET Standard 2.0]',
    'System.Windows.Forms.SystemInformation': 'Windows Forms, loaded with Add-Type -AssemblyName System.Windows.Forms inside a try [INFERENCE: part of .NET Framework since 1.1; '
                                              'its members are not checked here]',
}
# Values whose members no table describes: PowerShell's own objects, and COM objects.
PS_ROOTS = {'host', 'executioncontext', 'pscmdlet', 'myinvocation', 'psboundparameters', 'error', 'psversiontable', 'input', 'args', 'matches', 'this'}
DICTS = {'System.Collections.Hashtable', 'System.Collections.Specialized.OrderedDictionary', 'System.Collections.Generic.Dictionary', 'System.Collections.IDictionary'}
EXTRA_STATIC = {
    ('System.IO.Directory', 'createdirectory'): 'Directory.CreateDirectory(String, DirectorySecurity), .NET Framework only, called in New-PlProtectedDirectory in Windows PowerShell '
                                                '5.1 [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8.1, 2026-12-22]',
    ('System.IO.Directory', 'getaccesscontrol'): 'Directory.GetAccessControl(String, AccessControlSections), .NET Framework only, called in Get-PlFileAccess in Windows PowerShell 5.1 '
        '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.getaccesscontrol?view=netframework-4.8.1, 2026-12-23]',
    ('System.IO.Directory', 'setaccesscontrol'): 'Directory.SetAccessControl(String, DirectorySecurity), .NET Framework only, called in Set-PlFileAccess in Windows PowerShell 5.1 '
        '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.setaccesscontrol?view=netframework-4.8.1, 2026-12-23]',
    ('System.IO.File', 'getaccesscontrol'): 'File.GetAccessControl(String, AccessControlSections), .NET Framework only, called in Get-PlFileAccess in Windows PowerShell 5.1 '
        '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.file.getaccesscontrol?view=netframework-4.8.1, 2026-12-23]',
    ('System.IO.File', 'setaccesscontrol'): 'File.SetAccessControl(String, FileSecurity), .NET Framework only, called in Set-PlFileAccess in Windows PowerShell 5.1 '
        '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.file.setaccesscontrol?view=netframework-4.8.1, 2026-12-23]',
}
EXTRA_INSTANCE = {
    ('System.IO.FileStream', 'getaccesscontrol'): 'FileStream.GetAccessControl(), .NET Framework only, called in Get-PlStreamSecurity in Windows PowerShell 5.1 '
        '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.filestream.getaccesscontrol?view=netframework-4.8.1, 2026-12-23]',
}
# Methods of libraries that are not in the tables, each called on a value the code has tested for that type first.
EXTRA_METHODS = {
    'properties': 'Newtonsoft.Json.Linq.JObject.Properties(), called in ConvertFrom-PlJToken after "-is [Newtonsoft.Json.Linq.JObject]" [INFERENCE: Json.NET API]',
    'readall': 'System.Management.Automation.PSDataCollection[psobject].ReadAll(), on the output buffer of a pooled signature check in '
               'Invoke-PlSignaturePrefetch and Receive-PlSignatureAhead [VERIFIED by reflection in Windows PowerShell 5.1.19041 and PowerShell 7.7.1, 2026-12-11]',
    'beginstop': 'System.Management.Automation.PowerShell.BeginStop(AsyncCallback, Object), on a signature check that ran out of time in '
                 'Invoke-PlSignaturePrefetch and Stop-PlSignatureAhead [VERIFIED by reflection in Windows PowerShell 5.1.19041 and PowerShell 7.7.1, 2026-12-11]',
    'beginclose': 'System.Management.Automation.Runspaces.RunspacePool.BeginClose(AsyncCallback, Object), in Stop-PlSignatureAhead, where the pool is cast to that type '
                  '[VERIFIED by reflection in PowerShell 7.4.6, 2026-12-22; it ran in Windows PowerShell 5.1 in the same function since 1.13.0]',
    'addargument': 'System.Management.Automation.PowerShell.AddArgument(Object), where the window starts its worker '
                   '[VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.powershell.addargument, 2026-12-23]',
    'closeasync': 'System.Management.Automation.Runspaces.Runspace.CloseAsync(), in Stop-PlWorkerForClose, on the runspace of the window that did not stop in time '
                  '[VERIFIED by reflection in Windows PowerShell 5.1.26100.10248 and PowerShell 7.7.1, 2026-12-23]',
    'windows': 'Shell.Windows(), the COM object Shell.Application, in Get-PlDesktopShell [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/shell-windows, 2026-12-23]',
    'createshortcut': 'WshShell.CreateShortcut(strPathname), the COM object WScript.Shell, in Get-PlShortcutTarget [VERIFIED by calling it in Windows PowerShell 5.1 and PowerShell 7.7.1, 2026-12-23]',
    'namespace': 'Shell.NameSpace(vDir), the COM object Shell.Application, in Get-PlShortcutTarget '
                 '[VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/shell-namespace, 2026-12-23]',
    'parsename': 'Folder.ParseName(bName), in Get-PlShortcutTarget [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/folder-parsename, 2026-12-23]',
    'findwindowsw': 'ShellWindows.FindWindowSW(pvarLoc, pvarLocRoot, swClass, phwnd, swfwOptions), in Get-PlDesktopShell '
                    '[VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/exdisp/nf-exdisp-ishellwindows-findwindowsw, 2026-12-23]',
    'shellexecute': 'Shell.ShellExecute(sFile, vArguments, vDirectory, vOperation, vShow), all but the first optional, in Open-PlOnDesktop '
                    '[VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/shell-shellexecute, 2026-12-23]',
}
# Members PowerShell adds to every value, or to the kinds named.
PS_MEMBERS = {'psobject', 'pstypenames', 'psbase', 'psadapted', 'psextended', 'count', 'length', 'where', 'foreach', 'gettype', 'tostring', 'equals', 'gethashcode',
              'getenumerator', 'invoke', 'invokereturnasis', 'getnewclosure', 'chars', 'item', 'keys', 'values', 'value', 'name', 'key'}

FINDINGS = []
STATS = {'types': 0, 'statics': 0, 'typed': 0, 'untyped': 0, 'new': 0}
SEEN_TYPES = set()


def txt(src, n):
    return src[n.start_byte:n.end_byte].decode('ascii', 'replace')


def walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def bases(name):
    seen = []
    while name and name in TYPES and name not in seen:
        seen.append(name)
        name = TYPES[name].get('b', '')
    if seen and 'System.Object' not in seen and 'System.Object' in TYPES:
        seen.append('System.Object')
    return seen


def resolve(raw):
    """A type as written in the script to (full name, 'net' | 'ps' | ''), the last when nothing knows it."""
    t = raw.strip()
    if t.startswith('[') and t.endswith(']') and t.count('[') == t.count(']'):
        t = t[1:-1].strip()                                # the brackets of a type literal
    t = re.sub(r'\[\s*\]$', '', t).strip()                 # an array of the type
    t = re.sub(r'\[.*\]$', '', t).strip()                  # generic arguments
    t = re.sub(r'`\d+$', '', t)
    if not t:
        return '', 'ps'
    low = t.lower()
    if low in ACCEL:
        return ACCEL[low], 'net'
    if low in PS_ONLY:
        return t, 'ps'
    for cand in (t, 'System.' + t):
        if cand in TYPES:
            return cand, 'net'
        hit = next((k for k in TYPES if k.lower() == cand.lower()), '')
        if hit:
            return hit, 'net'
        if cand in EXTRA_TYPES:
            return cand, 'ps'
        if cand.startswith(PS_PREFIXES):
            return cand, 'ps'
    return t, ''


def fits(overloads, argc):
    return any(lo <= argc <= hi for lo, hi in overloads)


def static_member(tname, name, argc):
    """'' when [Type]::name (called with argc arguments, or read when argc is None) exists, else the reason."""
    if (tname, name.lower()) in EXTRA_STATIC:
        return ''
    low = name.lower()
    found = False
    for b in bases(tname):
        t = TYPES[b]
        if argc is not None:
            if low == 'new':
                ctors = t.get('ctor')
                if b != tname:
                    continue
                if t['k'] in ('struct', 'enum') and argc == 0:
                    return ''
                if ctors is None:
                    return 'has no public constructor'
                return '' if fits(ctors, argc) else 'has no constructor with %d argument(s) (it has: %s)' % (argc, arities(ctors))
            for mname, ovs in t.get('sm', {}).items():
                if mname.lower() == low:
                    found = True
                    if fits(ovs, argc):
                        return ''
            if found:
                return 'has no overload of %s with %d argument(s) (it has: %s)' % (name, argc, arities([o for m, ovs in t.get('sm', {}).items() if m.lower() == low for o in ovs]))
        else:
            for key in ('sp', 'sf', 'sm'):
                if any(m.lower() == low for m in t.get(key, {})):
                    return ''
            if any(v.lower() == low for v in t.get('v', [])):
                return ''
    return 'has no static %s %s' % ('method' if argc is not None else 'member', name)


def arities(ovs):
    return ', '.join(sorted({str(lo) if lo == hi else '%d to %d' % (lo, hi) for lo, hi in ovs}))


def instance_member(tname, name, argc):
    """'' when a value of the type has the member, else the reason."""
    low = name.lower()
    if low in PS_MEMBERS or (tname, low) in EXTRA_INSTANCE:
        return ''
    if argc is None and tname in DICTS:
        return ''                                          # a key read with a dot
    chain = bases(tname)
    for extra in list(chain):
        for i in TYPES[extra].get('i', []):
            if i in TYPES and i not in chain:
                chain.append(i)
    found = []
    for b in chain:
        t = TYPES[b]
        if argc is None:
            if any(m.lower() == low for m in list(t.get('p', {})) + list(t.get('f', {})) + list(t.get('m', {}))):
                return ''
        else:
            for mname, ovs in t.get('m', {}).items():
                if mname.lower() == low:
                    found.extend(ovs)
            for ev in t.get('e', []):
                if low in ('add_' + ev.lower(), 'remove_' + ev.lower()) and argc == 1:
                    return ''
            for p in t.get('p', {}):
                if low in ('get_' + p.lower(), 'set_' + p.lower()):
                    return ''
    if argc is not None and found:
        return '' if fits(found, argc) else 'has no overload of %s with %d argument(s) (it has: %s)' % (name, argc, arities(found))
    return 'has no %s %s' % ('method' if argc is not None else 'property', name)


ALL_METHODS = {}
ALL_EVENTS = set()
ALL_PROPS = set()
for _n, _t in TYPES.items():
    for _k in ('m', 'sm'):
        for _m, _ovs in _t.get(_k, {}).items():
            ALL_METHODS.setdefault(_m.lower(), []).extend(_ovs)
    for _e in _t.get('e', []) + _t.get('se', []):
        ALL_EVENTS.add(_e.lower())
    for _p in list(_t.get('p', {})) + list(_t.get('sp', {})):
        ALL_PROPS.add(_p.lower())


def anywhere(name, argc):
    low = name.lower()
    if low in PS_MEMBERS or low in EXTRA_METHODS:
        return ''
    if low.startswith('add_') or low.startswith('remove_'):
        return '' if low.split('_', 1)[1] in ALL_EVENTS else 'no type in the tables has an event %s' % name.split('_', 1)[1]
    if low.startswith('get_') or low.startswith('set_'):
        return '' if low.split('_', 1)[1] in ALL_PROPS else 'no type in the tables has a property %s' % name.split('_', 1)[1]
    if low not in ALL_METHODS:
        return 'no type in the tables has a method %s' % name
    if not fits(ALL_METHODS[low], argc):
        return 'no type in the tables has a method %s with %d argument(s) (they have: %s)' % (name, argc, arities(ALL_METHODS[low]))
    return ''


class File:
    def __init__(self, path, text):
        self.path = path
        self.text = text
        self.src = text.encode('ascii', 'replace')
        self.tree = compact._parse(text)
        self.variables = {}                                # where a function starts -> its typed_variables

    def add(self, node, rule, msg):
        FINDINGS.append((self.path, node.start_point[0] + 1, rule, msg))

    def argc(self, arglist):
        inner = next((c for c in arglist.children if c.type == 'argument_expression_list'), None)
        if inner is None:
            return 0
        return len([c for c in inner.children if c.type != ',' and c.type != 'comment'])

    def function_of(self, node):
        n = node.parent
        while n is not None and n.type != 'function_statement':
            n = n.parent
        return n

    def typed_variables(self, fn):
        """Variables of a function whose type is known: {name: full type}."""
        out = {}
        if fn is None:
            return out
        body = txt(self.src, fn)
        block = next((n for n in walk(fn) if n.type == 'param_block'), None)
        if block is not None:
            for m in re.finditer(r'\[([\w.]+(?:\[[\w., ]*\])?(?:\[\])?)\]\s*\$(\w+)', txt(self.src, block)):
                full, kind = resolve(m.group(1))
                if kind == 'net' and not m.group(1).rstrip().endswith('[]') and TYPES[full]['k'] != 'delegate':
                    out[m.group(2).lower()] = full
        # Assigned once, from New-Object T or [T]::new(...).
        assigned = {}
        for m in re.finditer(r'(?<![\w:$.])\$(\w+)\s*=(?!=)\s*([^\r\n]*)', body):
            assigned.setdefault(m.group(1).lower(), []).append(m.group(2))
        for name, rhs in assigned.items():
            if name in out:
                continue
            if any(re.search(r'New-Object\s+-ComObject', r, re.I) or re.match(r'^\[(?:powershell|runspacefactory|System\.Management\.Automation[\w.]*)\]::', r, re.I) for r in rhs):
                out[name] = '?'                            # a COM object or one of PowerShell's own: not in the tables
                continue
            if len(rhs) != 1:
                continue
            m = re.match(r"^\(?\s*New-Object\s+(?:-TypeName\s+)?['\"]?([\w.]+(?:\[[\w., ]*\])?)['\"]?", rhs[0]) or re.match(r'^\[([\w.]+(?:\[[\w., ]*\])?)\]::new\(', rhs[0])
            if m and not re.search(r'-ComObject', rhs[0], re.I):
                full, kind = resolve(m.group(1))
                if kind == 'net':
                    out[name] = full
        return out

    def receiver_type(self, node, typed):
        """The type of the expression a member is used on, when it can be told: full name or ''."""
        t = txt(self.src, node).strip()
        if re.match(r"^'[^']*'$", t) or re.match(r'^"[^"]*"$', t):
            return 'System.String'
        m = re.match(r'^\(\s*\[([\w.]+)\]\s*[^()]+\)$', t)
        if m:
            full, kind = resolve(m.group(1))
            return full if kind == 'net' else ''
        m = re.match(r'^\$(\w+)$', t)
        if m:
            return typed.get(m.group(1).lower(), '')
        return ''

    def run(self):
        for n in walk(self.tree.root_node):
            if n.type == 'type_literal':
                raw = txt(self.src, n)
                if n.parent is not None and n.parent.type in ('attribute',):
                    continue
                for part in [raw] + re.findall(r'\[([\w.]+)\]', raw[1:-1]):
                    full, kind = resolve(part)
                    STATS['types'] += 1
                    SEEN_TYPES.add(full)
                    if not kind:
                        self.add(n, 'N1', '%s is not a type of .NET Framework 4.8, WPF or PowerShell that the tables know' % (part if part.startswith('[') else '[' + part + ']'))
            elif n.type == 'command':
                name = next((c for c in n.children if c.type == 'command_name'), None)
                if name is None or txt(self.src, name).strip().lower() != 'new-object':
                    continue
                rest = txt(self.src, n)[len(txt(self.src, name)):].strip()
                if re.search(r'-ComObject', rest, re.I):
                    continue
                m = re.match(r"^(?:-TypeName\s+)?['\"]?([\w.]+(?:\[[^\]]*\])?)['\"]?\s*(.*)$", rest, re.S)
                if not m:
                    continue
                STATS['new'] += 1
                full, kind = resolve(m.group(1))
                SEEN_TYPES.add(full)
                if not kind:
                    self.add(n, 'N1', 'New-Object %s: not a type of .NET Framework 4.8, WPF or PowerShell that the tables know' % m.group(1))
                elif kind == 'net' and not m.group(2).strip() and TYPES[full]['k'] == 'class' and TYPES[full].get('ctor') is not None and not fits(TYPES[full]['ctor'], 0):
                    self.add(n, 'N2', 'New-Object %s without arguments: it has no constructor without parameters' % m.group(1))
                elif kind == 'net' and TYPES[full]['k'] == 'class' and TYPES[full].get('a') and not TYPES[full].get('ctor'):
                    self.add(n, 'N2', 'New-Object %s: the class is abstract or static and cannot be created' % m.group(1))
            elif n.type in ('invokation_expression', 'member_access'):
                kids = n.children
                if len(kids) < 3:
                    continue
                target = kids[0]
                op = next((c.type for c in kids if c.type in ('::', '.')), '')
                mem = next((c for c in kids if c.type == 'member_name'), None)
                if mem is None or not op:
                    continue
                name = txt(self.src, mem).strip()
                if not re.match(r'^[A-Za-z_]\w*$', name):
                    continue
                args = next((c for c in kids if c.type == 'argument_list'), None)
                argc = self.argc(args) if args is not None else None
                if n.type == 'member_access' and n.parent is not None and n.parent.type == 'invokation_expression' and n.parent.children[0] is n:
                    pass
                if op == '::':
                    if target.type != 'type_literal':
                        continue
                    full, kind = resolve(txt(self.src, target))
                    if kind != 'net':
                        continue
                    STATS['statics'] += 1
                    why = static_member(full, name, argc)
                    if why:
                        self.add(n, 'N2', '%s::%s: %s %s' % (txt(self.src, target), name, full, why))
                    continue
                fn = self.function_of(n)
                # Finding (after 1.35.1, R-567; since 1.10.0 or before): the key was id(fn), and the same files gave 0 findings in one
                # run and "no type in the tables has a method AddScript" in another, on a line nobody had touched.
                # Source: tree-sitter makes a new Python object each time a node is asked for, and Python gives the id of an
                # object that is gone to a later one (https://docs.python.org/3/library/functions.html#id). So one function had
                # many keys, and now and then a function was judged with the variables of another: 13 to 22 times in a run.
                # Decision: the key is where the function starts in the file. No two functions start at the same place, and
                # it is the same in every run. None stands for code outside every function.
                key = fn.start_byte if fn is not None else None
                if key not in self.variables:
                    self.variables[key] = self.typed_variables(fn)
                typed = self.variables[key]
                rtype = self.receiver_type(target, typed)
                root = re.match(r'^\$(?:script:|global:)?(\w+)', txt(self.src, target).strip())
                if rtype == '?' or (root and (root.group(1).lower() in PS_ROOTS or typed.get(root.group(1).lower()) == '?')):
                    STATS['outside'] = STATS.get('outside', 0) + 1
                    continue
                if rtype:
                    STATS['typed'] += 1
                    why = instance_member(rtype, name, argc)
                    if why:
                        self.add(n, 'N3', '%s.%s: a %s %s' % (txt(self.src, target)[:40], name, rtype, why))
                elif argc is not None:
                    STATS['untyped'] += 1
                    why = anywhere(name, argc)
                    if why:
                        self.add(n, 'N4', '%s.%s(...): %s' % (txt(self.src, target)[:40], name, why))


SEEDS = [
    ('N1', 'a type that does not exist', "function T { [System.IO.Paths]::GetTempPath() }", "function T { [System.IO.Path]::GetTempPath() }"),
    ('N1', 'a type only newer .NET has', "function T { $x = New-Object System.Text.Json.JsonDocumentOptions; $x }", "function T { $x = New-Object System.Text.StringBuilder; $x }"),
    ('N2', 'a static method that does not exist', "function T { [System.IO.Path]::Join('a', 'b') }", "function T { [System.IO.Path]::Combine('a', 'b') }"),
    ('N2', 'an overload only newer .NET has', "function T { [System.IO.File]::Move('a', 'b', $true) }", "function T { [System.IO.File]::Move('a', 'b') }"),
    ('N2', 'an enum value that does not exist', "function T { [System.StringComparison]::OrdinalIgnoreCases }", "function T { [System.StringComparison]::OrdinalIgnoreCase }"),
    ('N2', 'a constructor that does not exist', "function T { [System.Text.StringBuilder]::new(1, 2, 3, 4, 5) }", "function T { [System.Text.StringBuilder]::new(16) }"),
    ('N3', 'a string overload only newer .NET has', "function T { param([string]$Name) $Name.Contains('a', [StringComparison]::Ordinal) }", "function T { param([string]$Name) $Name.Contains('a') }"),
    ('N3', 'a misspelt method on a typed parameter', "function T { param([string]$Name) $Name.ToLowerInvarient() }", "function T { param([string]$Name) $Name.ToLowerInvariant() }"),
    ('N3', 'a method the created object does not have', "function T { $l = New-Object System.Collections.Generic.List[string]; $l.Push('a') }", "function T { $l = New-Object System.Collections.Generic.List[string]; $l.Add('a') }"),
    ('N3', 'a property a cast value does not have', "function T { param($x) ([string]$x).Lenght }", "function T { param($x) ([string]$x).Length }"),
    ('N4', 'a method name no type has', "function T { param($x) $x.SubString2(1) }", "function T { param($x) $x.Substring(1) }"),
    ('N4', 'an event no type has', "function T { param($b) $b.Add_Clicked({ }) }", "function T { param($b) $b.Add_Click({ 1 }) }"),
]
# Text without a defect, and how many functions it has: the variables are worked out once for each (R-567). A key that is not
# the same for every use in one function gives the first text two entries, in every run: the node of the first use is still
# held when that of the second is made, so their ids differ. A key two functions share gives the second text one entry.
# A mix-up itself is no test: it hangs on what the memory held before, and 300 small functions in a row never showed one.
FUNCTIONS = [
    ('one function with two uses', "function T { param([string]$Name) $Name.Trim(); $Name.Length }", 1),
    ('two functions on one line', "function T { param([string]$x) $x.Trim() } function U { param($x) $x.Push('a') }", 2),
]


def selftest():
    bad = 0
    for rule, what, seeded, clean in SEEDS:
        for text, want in ((seeded, True), (clean, False)):
            del FINDINGS[:]
            File('seed', text).run()
            hit = [f for f in FINDINGS if f[2] == rule]
            if want and not hit:
                bad += 1
                print('SELFTEST %s not caught: %s (findings: %s)' % (rule, what, [(f[2], f[3]) for f in FINDINGS]))
            if not want and FINDINGS:
                bad += 1
                print('SELFTEST %s: the clean twin of "%s" is reported: %s' % (rule, what, [(f[2], f[3]) for f in FINDINGS]))
    for what, text, functions in FUNCTIONS:
        del FINDINGS[:]
        seed = File('seed', text)
        seed.run()
        if len(seed.variables) != functions or FINDINGS:
            bad += 1
            print('SELFTEST variables: %s: worked out for %d function(s) instead of %d (findings: %s)' % (what, len(seed.variables), functions, [(f[2], f[3]) for f in FINDINGS]))
    del FINDINGS[:]
    for k in STATS:
        STATS[k] = 0
    SEEN_TYPES.clear()
    rules = sorted({s[0] for s in SEEDS})
    print('netcheck selftest: %d seeded defects over %d rules (%s), %s' % (len(SEEDS), len(rules), ', '.join(rules), 'each caught and each clean twin passed; variables worked out once per function' if not bad else '%d FAILED' % bad))
    return bad


def main():
    if selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    for path in sorted((ROOT / 'src').glob('*.ps1')):
        File(path.name, path.read_text(encoding='ascii')).run()
    for path, line, rule, msg in sorted(FINDINGS):
        print('%s:%d %s %s' % (path, line, rule, msg))
    print('netcheck: %d type references (%d distinct types), %d New-Object, %d static members, %d members on values of a known type, %d method calls on other values (%d more on COM objects and PowerShell\'s own, which the tables do not describe); tables of %d .NET and %d WPF types; %d finding(s)'
          % (STATS['types'], len(SEEN_TYPES), STATS['new'], STATS['statics'], STATS['typed'], STATS['untyped'], STATS.get('outside', 0), len(NET), len(WPF), len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
