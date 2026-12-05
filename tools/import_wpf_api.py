#!/usr/bin/env python3
"""Builds tools/wpf_api.json: the public API of WPF as a table of names, for tools/xamlcheck.py.

The window of Palisade is XAML text inside a PowerShell script, loaded at run time. One wrong element, property
or enum value stops the whole window from opening, and nothing in the build environment can load WPF. So the
build checks the XAML against the API itself. The API comes from the reference sources Microsoft publishes for
WPF (github.com/dotnet/wpf, MIT licence): four generated C# files that list every public type and member with
empty bodies. This script reads those files as text and keeps the names: types, base types, properties and
whether they can be set, events, attached properties, enum members, content properties, methods with their
parameter counts.

The release/3.0 branch is used on purpose. .NET Core 3.0 was the port of the WPF of .NET Framework 4.8, which
is what Windows PowerShell 5.1 runs on; later branches add API that 5.1 does not have (ThemeMode, for one).
What 3.0 lists and 4.8 lacks, if anything, this table cannot show: see docs/REVIEW.md.

    git clone --depth 1 --branch release/3.0 --filter=blob:none --sparse https://github.com/dotnet/wpf wpf30
    python3 -I tools/import_wpf_api.py <folder with the four ref .cs files> tools/wpf_api.json <commit id>

The input is data from outside: it is parsed line by line as text and nothing in it is executed.
"""
import json
import pathlib
import re
import sys

FILES = ['WindowsBase.cs', 'System.Xaml.cs', 'PresentationCore.cs', 'PresentationFramework.cs']
# The CLR namespaces the XAML presentation namespace stands for (XmlnsDefinition attributes of the WPF assemblies).
XAML_NAMESPACES = ['System.Windows', 'System.Windows.Automation', 'System.Windows.Controls', 'System.Windows.Controls.Primitives',
                   'System.Windows.Data', 'System.Windows.Documents', 'System.Windows.Ink', 'System.Windows.Input', 'System.Windows.Media',
                   'System.Windows.Media.Animation', 'System.Windows.Media.Effects', 'System.Windows.Media.Imaging',
                   'System.Windows.Media.Media3D', 'System.Windows.Media.TextFormatting', 'System.Windows.Navigation',
                   'System.Windows.Shapes', 'System.Windows.Shell', 'System.Diagnostics']
MODS = {'static', 'virtual', 'override', 'abstract', 'sealed', 'new', 'unsafe', 'extern', 'readonly', 'partial', 'async', 'volatile'}
TYPE_RE = re.compile(r'^(?P<vis>public|protected internal|protected|internal|private)?\s*(?P<mods>(?:(?:static|abstract|sealed|partial|readonly|unsafe|new|ref)\s+)*)'
                     r'(?P<kind>class|struct|interface|enum)\s+(?P<name>[A-Za-z_]\w*)(?P<gen><[^>]*>)?\s*(?::\s*(?P<bases>.+?))?\s*(?:where\s.*)?$')
NS_RE = re.compile(r'^namespace\s+([\w.]+)\s*$')
DELEGATE_RE = re.compile(r'^(?:public|protected)\s+delegate\s+.+?\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*\(.*\)\s*(?:where\s.*)?;$')
CONTENT_RE = re.compile(r'ContentPropertyAttribute\("(\w+)"\)')
PART_RE = re.compile(r'TemplatePartAttribute\(Name\s*=\s*"(\w+)"\s*,\s*Type\s*=\s*typeof\(([\w.]+)\)\)')
ENUM_RE = re.compile(r'^([A-Za-z_]\w*)\s*(?:=\s*[^,]+)?,?$')


def split_top(text, sep=','):
    """Splits at separators that are outside <>, (), [] and string literals."""
    out, depth, cur, quote = [], 0, [], ''
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ''
            continue
        if ch in '"\'':
            quote = ch
        elif ch in '<([':
            depth += 1
        elif ch in '>)]':
            depth -= 1
        if ch == sep and depth == 0:
            out.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    last = ''.join(cur).strip()
    if last:
        out.append(last)
    return out


def strip_generic(name):
    return re.sub(r'<.*>$', '', name.strip())


def head_parts(head):
    """'public static readonly Foo.Bar<Baz> Name' -> (set of modifiers, 'Foo.Bar<Baz>', 'Name')."""
    words = split_top(head, ' ')
    mods = set()
    while words and words[0] in MODS:
        mods.add(words.pop(0))
    if len(words) < 2:
        return mods, '', (words[0] if words else '')
    return mods, ' '.join(words[:-1]), words[-1]


def new_type(kind, full, bases, mods, attrs):
    t = {'k': kind}
    if bases:
        t['bases'] = bases
    if 'abstract' in mods or ('static' in mods and kind == 'class'):
        t['a'] = 1
    if 'static' in mods:
        t['s'] = 1
    for a in attrs:
        m = CONTENT_RE.search(a)
        if m:
            t['cp'] = m.group(1)
        if 'TypeConverterAttribute' in a:
            t['tc'] = 1
        # The named parts a control looks for in its template: [TemplatePart(Name="PART_Track", Type=typeof(Track))].
        m = PART_RE.search(a)
        if m:
            t.setdefault('tp', []).append([m.group(1), m.group(2)])
    return t


def parse_file(path, types):
    ns = ''
    stack = []          # (full type name or None for a namespace, depth at which its body opened)
    depth = 0
    attrs = []
    pending = None      # a type whose opening brace is on the next line
    for raw in path.read_text(encoding='utf-8-sig', errors='replace').splitlines():
        line = raw.strip()
        if not line or line.startswith('//') or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']') and not line.startswith('[assembly:'):
            attrs.append(line)
            continue
        if line.startswith('[assembly:') or line.startswith('using '):
            continue
        m = NS_RE.match(line)
        if m:
            ns = m.group(1)
            pending = ('ns', None)
            continue
        if line == '{':
            depth += 1
            if pending is not None:
                stack.append((pending[1], depth))
                pending = None
            continue
        if line == '}':
            if stack and stack[-1][1] == depth:
                stack.pop()
            depth -= 1
            attrs = []
            continue
        cur = stack[-1][0] if stack else None
        m = DELEGATE_RE.match(line)
        if m:
            outer = cur + '.' if cur else (ns + '.' if ns else '')
            types.setdefault(outer + m.group(1), {'k': 'delegate'})
            attrs = []
            continue
        m = TYPE_RE.match(line)
        if m and (m.group('vis') or cur is None or True):
            vis = m.group('vis') or ''
            name = m.group('name')
            outer = cur + '.' if cur else (ns + '.' if ns else '')
            full = outer + name
            mods = set((m.group('mods') or '').split())
            bases = [strip_generic(b) for b in split_top(m.group('bases') or '')]
            if vis in ('public', 'protected', 'protected internal'):
                t = types.get(full)
                if t is None:
                    t = new_type(m.group('kind'), full, bases, mods, attrs)
                    types[full] = t
                elif bases and 'bases' not in t:
                    t['bases'] = bases
                pending = ('type', full)
            else:
                pending = ('type', None)
            attrs = []
            continue
        if cur is None or cur not in types:
            attrs = []
            continue
        t = types[cur]
        if t['k'] == 'enum':
            m = ENUM_RE.match(line)
            if m:
                t.setdefault('v', []).append(m.group(1))
            attrs = []
            continue
        member_attrs, attrs = attrs, []
        # Interface members carry no visibility; everything else must be public to count.
        if t['k'] != 'interface':
            if not line.startswith('public '):
                continue
            line = line[len('public '):]
        if ' operator ' in line or line.startswith('operator ') or line.startswith('implicit ') or line.startswith('explicit '):
            continue
        brace = line.find('{')
        paren = line.find('(')
        semi = line.endswith(';')
        if paren >= 0 and (brace < 0 or paren < brace):
            head = line[:paren]
            if 'this[' in head or ' this [' in head:
                continue
            close = line.rfind(')', 0, brace if brace >= 0 else len(line))
            params = split_top(line[paren + 1:close]) if close > paren else []
            # A "params" array takes any number of arguments from PowerShell.
            most = 99 if params and params[-1].startswith('params ') else len(params)
            least = len([p for p in params if '=' not in p and not p.startswith('params ')])
            mods, rtype, name = head_parts(head)
            name = strip_generic(name)
            if '.' in name:
                continue                                  # an explicit interface implementation
            simple = cur.rsplit('.', 1)[-1]
            if not rtype and name == simple:
                if most == 0:
                    t['c'] = 1
                t.setdefault('ctor', [])
                if [least, most] not in t['ctor']:
                    t['ctor'].append([least, most])
                continue
            key = 'sm' if 'static' in mods else 'm'
            lst = t.setdefault(key, {}).setdefault(name, [])
            if [least, most] not in lst:
                lst.append([least, most])
            if 'static' in mods and name.startswith('Set') and len(name) > 3 and most == 2:
                # An attached property: static void SetX(element, value).
                vtype = params[1].rsplit(' ', 1)[0].strip()
                t.setdefault('ap', {})[name[3:]] = strip_generic(vtype) if '<' not in vtype else vtype
            continue
        if brace >= 0:
            head, tail = line[:brace], line[brace:]
            if ' event ' in ' ' + head:
                mods, _etype, name = head_parts(head.replace('event ', '', 1))
                (t.setdefault('se', []) if 'static' in mods else t.setdefault('e', [])).append(name)
                continue
            if 'this[' in head:
                continue
            mods, ptype, name = head_parts(head)
            if not name or '.' in name:
                continue
            has_get = re.search(r'(?<![\w.])get\b', tail) is not None
            pub_set = re.search(r'(?<!protected )(?<!internal )(?<!private )(?<![\w.])set\b', tail) is not None
            if not has_get and not pub_set:
                continue
            entry = [ptype, 1 if pub_set else 0]
            if any('TypeConverterAttribute' in a for a in member_attrs):
                entry.append('tc')
            t.setdefault('sp' if 'static' in mods else 'p', {})[name] = entry
            continue
        if semi:
            body = line[:-1]
            if ' event ' in ' ' + body:
                mods, _etype, name = head_parts(body.replace('event ', '', 1))
                (t.setdefault('se', []) if 'static' in mods else t.setdefault('e', [])).append(name)
                continue
            if body.startswith('const '):
                body = 'static ' + body[len('const '):]
            body = body.split('=', 1)[0].strip()
            mods, ftype, name = head_parts(body)
            if not name:
                continue
            if 'static' in mods:
                t.setdefault('sf', {})[name] = ftype
                if name.endswith('Property') and ftype.endswith('DependencyProperty'):
                    t.setdefault('dp', []).append(name[:-len('Property')])
            else:
                t.setdefault('f', {})[name] = ftype


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    src = pathlib.Path(sys.argv[1])
    out = pathlib.Path(sys.argv[2])
    commit = sys.argv[3] if len(sys.argv) > 3 else ''
    types = {}
    for f in FILES:
        parse_file(src / f, types)
    interfaces = {n for n, t in types.items() if t['k'] == 'interface'}
    for n, t in types.items():
        bases = t.pop('bases', [])
        if t['k'] in ('class',):
            base = next((b for b in bases if b not in interfaces and not re.match(r'^(?:[\w.]+\.)?I[A-Z]\w*$', b)), '')
            if base:
                t['b'] = base
        for k in ('e', 'se', 'dp', 'v'):
            if k in t:
                t[k] = sorted(set(t[k])) if k != 'v' else t[k]
    model = {
        'about': 'Public API of WPF as names only, read from the reference sources of github.com/dotnet/wpf (MIT licence), branch release/3.0. '
                 'Written by tools/import_wpf_api.py; read by tools/xamlcheck.py and tools/netcheck.py.',
        'source': 'https://github.com/dotnet/wpf/tree/release/3.0/src/Microsoft.DotNet.Wpf/src', 'commit': commit,
        'xamlNamespaces': XAML_NAMESPACES, 'types': dict(sorted(types.items())),
    }
    out.write_text(json.dumps(model, separators=(',', ':'), sort_keys=False), encoding='ascii')
    kinds = {}
    for t in types.values():
        kinds[t['k']] = kinds.get(t['k'], 0) + 1
    print('%d types (%s), %d bytes -> %s' % (len(types), ', '.join('%d %s' % (v, k) for k, v in sorted(kinds.items())), out.stat().st_size, out))


if __name__ == '__main__':
    main()
