#!/usr/bin/env python3
"""
The XAML of Palisade's windows, checked against the public API of WPF. No PowerShell and no Windows needed.

The windows are XAML text in here-strings of src/80_gui.ps1, handed to XamlReader.Load when the script starts.
A name WPF does not know (an element, a property, an enum value, a resource key) makes that call throw, and the
window never opens. tools/pslint.py checks that the text is well-formed XML; this tool checks what it says,
against tools/wpf_api.json (the API as Microsoft publishes it, see tools/import_wpf_api.py).

Rules:
  X1  every element is a WPF class that can be created, or a property element of its parent
  X2  every attribute is a property that can be set, or an attached property of a class that has it; a
      property is not set twice
  X3  every literal value fits the type of its property (enum member, True/False, number, length, grid
      length, thickness, colour, font weight, duration and so on)
  X4  a Setter, Trigger or Condition names a property of the style's or template's target type (or of the
      element it targets by name), with a value of that property's type; an EventTrigger names an event
  X5  markup extensions: the extension exists, its named arguments are its properties, {x:Type} names a type,
      {x:Static} names a static member, and a {StaticResource} key is defined in an enclosing scope, and
      before the reference when the reference is not inside a template (WPF resolves those while loading)
  X6  x:Name is unique in its name scope; a Binding's ElementName and a Setter's TargetName name an element
  X7  content: a class that takes one child gets one child, a class that takes none gets none
  X8  what XamlReader.Load refuses: x:Class, x:Code and event handlers written in the XAML
  X9  a Storyboard.TargetProperty path resolves, property by property, and ends at a value the animation
      can animate (ColorAnimation at a Color, DoubleAnimation at a Double, ThicknessAnimation at a Thickness)
  X10 a colour taken by name ({DynamicResource Pl.Name}) is a name of the theme table in src/05_data.ps1; a
      name that is not there would show nothing, without an error
  X11 a control template has the named parts its control looks for (PART_...), each of the type the control
      expects, and no PART_ name the control does not look for: a control whose part is missing draws and then
      does not work (a scroll bar that cannot be dragged, a text box that shows no text)
  X12 a window definition carries the three markers New-PlWindow replaces, once each
  X13 a binding whose source is known from the XAML itself (the templated control, an ancestor type, the element
      itself, an element by name) names a property of that source, and a ContentPresenter's ContentSource in a
      control template names a property of the control. WPF reports neither: the popup of a combo box whose
      binding is misspelt never opens, and a tab whose ContentSource is misspelt has no label
  X14 one look for every window. Each window defines one implicit Button style, with the same padding and
      minimum width as the others; a Button takes its look from a style and sets none of it itself; the Icon
      style is the same wherever it is defined; every margin and padding of a window is a step of one spacing
      scale (SPACING, a negative step where a panel takes back the margin of the buttons in it); and the
      content of every window and every tab sits the same distance from the edge; and a tab, or a window without
      tabs, has at most one primary button, so the command that matters most there is the one that stands out.
      Nothing breaks without it, which is why it is checked: the buttons of five windows drifted to three paddings
      and two gaps, and a tab once had two primary buttons side by side

A window is built from its definition plus the base styles of the theme and, with Palisade's own controls, the
title bar frame (src/78_theme.ps1). Every window is therefore checked twice, as New-PlWindow assembles it: with
the own templates and the frame, and with the stock styles. A finding names the file and line the text came from.

    python3 tools/xamlcheck.py                 # check src/*.ps1, exit 1 on any finding
    python3 tools/xamlcheck.py --selftest      # every rule must catch its seeded defect and pass the clean twin
    python3 tools/xamlcheck.py --show PlMainXaml Own     # print a window as New-PlWindow assembles it
"""
import json
import pathlib
import re
import sys
import xml.parsers.expat

ROOT = pathlib.Path(__file__).resolve().parent.parent
API = json.loads((ROOT / 'tools' / 'wpf_api.json').read_text(encoding='ascii'))
TYPES = API['types']
XAML_NS = API['xamlNamespaces']
NS_WPF = 'http://schemas.microsoft.com/winfx/2006/xaml/presentation'
NS_X = 'http://schemas.microsoft.com/winfx/2006/xaml'
NS_XML = 'http://www.w3.org/XML/1998/namespace'
X_TYPES = {'Type': 'System.Windows.Markup.TypeExtension', 'Static': 'System.Windows.Markup.StaticExtension', 'Null': 'System.Windows.Markup.NullExtension',
           'Array': 'System.Windows.Markup.ArrayExtension', 'Reference': 'System.Windows.Markup.Reference'}
X_DIRECTIVES = {'Name', 'Key', 'Uid', 'Shared', 'FieldModifier', 'TypeArguments', 'Class', 'Subclass', 'ClassModifier', 'Code'}
X_REFUSED = {'Class': 'x:Class needs a compiled window', 'Subclass': 'x:Subclass needs a compiled window', 'Code': 'x:Code needs a compiled window',
             'ClassModifier': 'x:ClassModifier needs a compiled window'}
TEMPLATES = ('System.Windows.FrameworkTemplate',)
KEYWORDS = {'bool': 'System.Boolean', 'int': 'System.Int32', 'double': 'System.Double', 'string': 'System.String', 'object': 'System.Object',
            'long': 'System.Int64', 'float': 'System.Single', 'byte': 'System.Byte', 'short': 'System.Int16', 'uint': 'System.UInt32',
            'char': 'System.Char', 'decimal': 'System.Decimal'}
NUM = r'[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?'
LEN = r'(?:' + NUM + r'(?:px|in|cm|pt)?|Auto|NaN)'
RE_NUM = re.compile('^' + NUM + '$')
RE_INT = re.compile(r'^[-+]?\d+$')
RE_LEN = re.compile('^' + LEN + '$', re.I)
RE_COLOR = re.compile(r'^#(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$')
RE_TIMESPAN = re.compile(r'^-?(?:(?:\d+\.)?\d{1,2}:\d{1,2}(?::\d{1,2}(?:\.\d{1,7})?)?|\d+)$')
RE_GRIDLEN = re.compile(r'^(?:Auto|(?:' + NUM + r')?\*|' + NUM + r'(?:px|in|cm|pt)?)$', re.I)
RE_DGLEN = re.compile(r'^(?:Auto|SizeToCells|SizeToHeader|(?:' + NUM + r')?\*|' + NUM + r'(?:px|in|cm|pt)?)$', re.I)

MARKERS = ('<!--PL-BASE-STYLES-->', '<!--PL-FRAME-HEAD-->', '<!--PL-FRAME-TAIL-->')
# Parts a control looks for and works without, for what Palisade uses it for.
OPTIONAL_PARTS = {('System.Windows.Controls.ComboBox', 'PART_EditableTextBox'): 'only an editable combo box has a text box',
                  ('System.Windows.Controls.ProgressBar', 'PART_GlowRect'): 'the moving highlight of the Windows look',
                  ('System.Windows.Controls.MenuItem', 'PART_Popup'): 'only a menu item with a submenu opens one'}


def theme_tokens():
    """The names of the theme table in src/05_data.ps1."""
    try:
        data = (ROOT / 'src' / '05_data.ps1').read_text(encoding='ascii')
    except OSError:
        return set()
    m = re.search(r'\$script:PlThemeTable = @\((.*?)\n\)', data, re.S)
    return {line.split('|')[0] for line in re.findall(r"^\s*'([^']*)'\s*$", m.group(1), re.M)} if m else set()


TOKENS = theme_tokens()
# Enums of .NET itself that a WPF property takes; the WPF API table holds only the WPF assemblies.
OUTSIDE_ENUMS = {'ListSortDirection': {'ascending', 'descending'}}
RE_PATH = re.compile(r'^\s*(?:F\s*[01]\s*)?[Mm](?:[\s,]*(?:[MmLlHhVvCcSsQqTtAaZz]|' + NUM + r'))*\s*$')

FINDINGS = []
STATS = {'documents': 0, 'elements': 0, 'attributes': 0, 'values': 0, 'unchecked': 0, 'extensions': 0, 'setters': 0}
UNCHECKED_TYPES = {}


def find(where, line, rule, msg):
    FINDINGS.append((where, line, rule, msg))


# ---------------------------------------------------------------- the API table

def bases(name):
    """The type and its base types, nearest first, as far as the table knows them."""
    seen = []
    while name and name in TYPES and name not in seen:
        seen.append(name)
        name = TYPES[name].get('b', '')
    return seen


def is_a(name, ancestor):
    return ancestor in bases(name)


def resolve_type(local, prefix_ns=NS_WPF):
    """A XAML element or type name to the full CLR name, or ''."""
    local = local.strip()
    if ':' in local:
        pre, local = local.split(':', 1)
        if pre == 'x':
            return X_TYPES.get(local, X_TYPES.get(local.replace('Extension', ''), ''))
        return ''
    if prefix_ns == NS_X:
        return X_TYPES.get(local, '')
    if local in TYPES:
        return local
    for ns in XAML_NS:
        if ns + '.' + local in TYPES:
            return ns + '.' + local
    if 'System.Windows.Markup.' + local in TYPES:
        return 'System.Windows.Markup.' + local
    return ''


def member(tname, prop):
    """('p', [type, settable, ...], owner) for a property, ('e', None, owner) for an event, or None."""
    for b in bases(tname):
        t = TYPES[b]
        if prop in t.get('p', {}):
            return ('p', t['p'][prop], b)
        if prop in t.get('e', []):
            return ('e', None, b)
    return None


def attached(owner, prop):
    """The value type of an attached property Owner.Prop, or None."""
    for b in bases(owner):
        t = TYPES[b]
        if prop in t.get('ap', {}):
            return t['ap'][prop]
    return None


def is_dp(tname, prop):
    return any(prop in TYPES[b].get('dp', []) for b in bases(tname))


def content_property(tname):
    for b in bases(tname):
        if 'cp' in TYPES[b]:
            return TYPES[b]['cp']
    return ''


def is_collection(ptype):
    """Whether a property of this type takes several children in XAML."""
    p = ptype.strip().rstrip('?')
    simple = re.sub(r'<.*>$', '', p).rsplit('.', 1)[-1]
    if simple.endswith('Collection') or simple.endswith('Dictionary') or simple in ('IList', 'IEnumerable', 'ICollection', 'IDictionary', 'IAddChild'):
        return True
    full = resolve_type(simple) if p not in TYPES else p
    return any(b.rsplit('.', 1)[-1].endswith('Collection') or b.rsplit('.', 1)[-1].endswith('Dictionary') for b in bases(full)[1:])


def static_names(tname):
    t = TYPES.get(tname, {})
    return set(t.get('sp', {})) | set(t.get('sf', {})) | set(t.get('v', []))


COLOR_NAMES = {n.lower() for n in static_names('System.Windows.Media.Colors')}
FONT_WEIGHTS = {n.lower() for n in static_names('System.Windows.FontWeights')}
FONT_STYLES = {n.lower() for n in static_names('System.Windows.FontStyles')}
FONT_STRETCHES = {n.lower() for n in static_names('System.Windows.FontStretches')}
CURSORS = {n.lower() for n in static_names('System.Windows.Input.Cursors')}
TEXT_DECORATIONS = {n.lower() for n in static_names('System.Windows.TextDecorations')} | {'none'}


# ---------------------------------------------------------------- values

def split_top(text, sep=','):
    out, depth, cur, quote = [], 0, [], ''
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ''
            continue
        if ch == "'":
            quote = ch
        elif ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        if ch == sep and depth == 0:
            out.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    last = ''.join(cur).strip()
    if last or out:
        out.append(last)
    return out


def numbers(value, allowed, pattern=LEN):
    parts = [p for p in re.split(r'[,\s]+', value.strip()) if p != '']
    return len(parts) in allowed and all(re.match('^' + pattern + '$', p, re.I) for p in parts)


def check_value(ptype, value, flags=()):
    """'' when the literal fits the type, a reason when it does not, None when the type has no rule here."""
    t = ptype.strip()
    nullable = t.endswith('?')
    t = t.rstrip('?')
    v = value.strip()
    full = KEYWORDS.get(t, t)
    if full in ('System.String', 'System.Object', 'string', 'object'):
        return ''
    if full == 'System.Boolean':
        return '' if v.lower() in ('true', 'false') else 'is not True or False'
    if full in ('System.Int32', 'System.Int64', 'System.Int16', 'System.Byte', 'System.UInt32'):
        return '' if RE_INT.match(v) else 'is not a whole number'
    if full in ('System.Double', 'System.Single', 'System.Decimal'):
        if 'tc' in flags:
            return '' if RE_LEN.match(v) or v.lower() in ('infinity', '-infinity') else 'is not a length (a number, optionally px, in, cm or pt, or Auto)'
        return '' if RE_NUM.match(v) or v.lower() in ('nan', 'infinity', '-infinity') else 'is not a number'
    if full in TYPES and TYPES[full]['k'] == 'enum':
        names = {n.lower() for n in TYPES[full].get('v', [])}
        parts = [p.strip().lower() for p in v.split(',')]
        bad = [p for p in parts if p not in names and not RE_INT.match(p)]
        return '' if not bad else 'is not a value of %s (%s)' % (full.rsplit('.', 1)[-1], ', '.join(TYPES[full].get('v', [])[:12]))
    simple = full.rsplit('.', 1)[-1]
    if simple in ('Brush', 'SolidColorBrush', 'Color'):
        return '' if RE_COLOR.match(v) or v.lower() in COLOR_NAMES or v.lower().startswith('sc#') else 'is not a colour (#RGB, #ARGB, #RRGGBB, #AARRGGBB or a colour name)'
    if simple == 'Thickness':
        return '' if numbers(v, (1, 2, 4)) and 'auto' not in v.lower() else 'is not a thickness (1, 2 or 4 numbers)'
    if simple == 'CornerRadius':
        return '' if numbers(v, (1, 4), NUM) else 'is not a corner radius (1 or 4 numbers)'
    if simple == 'GridLength':
        return '' if RE_GRIDLEN.match(v) else 'is not a grid length (a number, Auto, * or n*)'
    if simple == 'DataGridLength':
        return '' if RE_DGLEN.match(v) else 'is not a column width (a number, Auto, *, n*, SizeToCells or SizeToHeader)'
    if simple == 'FontWeight':
        return '' if v.lower() in FONT_WEIGHTS or (RE_INT.match(v) and 1 <= int(v) <= 999) else 'is not a font weight'
    if simple == 'FontStyle':
        return '' if v.lower() in FONT_STYLES else 'is not a font style'
    if simple == 'FontStretch':
        return '' if v.lower() in FONT_STRETCHES or RE_INT.match(v) else 'is not a font stretch'
    if simple == 'FontFamily':
        return '' if v else 'is empty'
    if simple == 'Cursor':
        return '' if v.lower() in CURSORS or v.lower().endswith(('.cur', '.ani')) else 'is not a cursor name'
    if simple == 'Duration':
        return '' if v.lower() in ('automatic', 'forever') or RE_TIMESPAN.match(v) else 'is not a duration (h:m:s, Automatic or Forever)'
    if simple in ('TimeSpan', 'KeyTime'):
        return '' if RE_TIMESPAN.match(v) or (simple == 'KeyTime' and (v.lower() in ('uniform', 'paced') or re.match('^' + NUM + '%$', v))) else 'is not a time (h:m:s)'
    if simple == 'RepeatBehavior':
        return '' if v.lower() == 'forever' or re.match('^' + NUM + 'x$', v, re.I) or RE_TIMESPAN.match(v) else 'is not a repeat behaviour (Forever, nx or a time)'
    if simple in ('Point', 'Size', 'Vector'):
        return '' if numbers(v, (2,), NUM) else 'is not two numbers'
    if simple in ('Rect', 'Int32Rect'):
        return '' if numbers(v, (4,), NUM) or v.lower() == 'empty' else 'is not four numbers'
    if simple == 'DoubleCollection':
        return '' if numbers(v, range(0, 64), NUM) else 'is not a list of numbers'
    if simple == 'TextDecorationCollection':
        return '' if all(p.strip().lower() in TEXT_DECORATIONS for p in v.split(',')) else 'is not a text decoration'
    if simple == 'Type':
        return '' if resolve_type(v) else 'is not a WPF type'
    if simple in OUTSIDE_ENUMS:
        return '' if v.lower() in OUTSIDE_ENUMS[simple] else 'is not a value of %s (%s)' % (simple, ', '.join(sorted(OUTSIDE_ENUMS[simple])))
    if simple == 'Geometry':
        return '' if RE_PATH.match(v) else 'is not path data (it starts with M and holds only path commands and numbers)'
    if nullable and v.lower() in ('', 'null'):
        return ''
    return None


# ---------------------------------------------------------------- the document

class Node:
    def __init__(self, tag, attrs, line, parent):
        self.ns, self.local = tag
        self.attrs = attrs           # [(ns, local, value)]
        self.line = line
        self.parent = parent
        self.children = []
        self.text = ''
        self.type = ''               # full CLR type of an object element
        self.prop = None             # (owner type, property name) of a property element
        self.order = 0               # position in document order

    def attr(self, local, ns=''):
        for n, name, v in self.attrs:
            if name == local and n == ns:
                return v
        return None

    def objects(self):
        return [c for c in self.children if c.prop is None]

    def ancestors(self):
        n = self.parent
        while n is not None:
            yield n
            n = n.parent


def parse(text, where, first_line):
    """XML text to a tree of Nodes; None (and a finding) when it is not well-formed."""
    parser = xml.parsers.expat.ParserCreate(namespace_separator=' ')
    parser.ordered_attributes = True
    root = [None]
    stack = []

    def split(name):
        if ' ' in name:
            ns, local = name.split(' ', 1)
            return ns, local
        return '', name

    def start(name, attrs):
        ns, local = split(name)
        pairs = []
        for i in range(0, len(attrs), 2):
            ans, alocal = split(attrs[i])
            pairs.append((ans, alocal, attrs[i + 1]))
        node = Node((ns, local), pairs, first_line + parser.CurrentLineNumber - 1, stack[-1] if stack else None)
        if stack:
            stack[-1].children.append(node)
        else:
            root[0] = node
        stack.append(node)

    def end(_name):
        stack.pop()

    def chars(data):
        if stack:
            stack[-1].text += data

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        parser.Parse(text, True)
    except xml.parsers.expat.ExpatError as e:
        find(where, first_line + getattr(e, 'lineno', 1) - 1, 'X1', 'not well-formed XML: %s' % e)
        return None
    return root[0]


def in_template(node):
    """Whether the node sits inside the body of a template (content WPF builds later, in its own name scope)."""
    for a in node.ancestors():
        if a.type and any(is_a(a.type, t) for t in TEMPLATES):
            return a
    return None


def name_scope(node):
    t = in_template(node)
    return id(t) if t is not None else 0


def target_type_of(node):
    """The type a Style or ControlTemplate around the node is for: ('type', full name) or ('', '')."""
    for a in [node] + list(node.ancestors()):
        if a.type in ('System.Windows.Style', 'System.Windows.Controls.ControlTemplate', 'System.Windows.DataTemplate'):
            raw = a.attr('TargetType') or a.attr('DataType')
            if raw is None:
                return ''
            m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', raw.strip())
            return resolve_type(m.group(1) if m else raw)
    return ''


class Doc:
    def __init__(self, where, root):
        self.where = where
        self.root = root
        self.names = {}              # scope -> {name: node}
        self.keys = []               # (key, holder node (element whose Resources hold it), line, defining node)
        self.count = 0

    def collect(self, node):
        """Types every node, and gathers names and resource keys."""
        parent = node.parent
        self.count += 1
        node.order = self.count
        if node.ns == NS_X:
            node.type = X_TYPES.get(node.local, '')
        elif '.' in node.local and node.ns == NS_WPF:
            owner, prop = node.local.rsplit('.', 1)
            node.prop = (resolve_type(owner), prop)
        elif node.ns == NS_WPF:
            node.type = resolve_type(node.local)
        name = node.attr('Name', NS_X) or (node.attr('Name') if node.prop is None else None)
        if name:
            scope = self.names.setdefault(name_scope(node), {})
            if name in scope:
                find(self.where, node.line, 'X6', 'the name %s is already used on line %d' % (name, scope[name].line))
            scope[name] = node
        if parent is not None and parent.prop is not None and parent.prop[1] == 'Resources' or (parent is not None and parent.type == 'System.Windows.ResourceDictionary'):
            key = node.attr('Key', NS_X)
            if key is None and node.type == 'System.Windows.Style':
                tt = node.attr('TargetType')
                if tt:
                    m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', tt.strip())
                    key = '{x:Type %s}' % (m.group(1) if m else tt.strip())
            holder = parent.parent if parent.prop is not None else parent
            if key is None and node.type not in ('System.Windows.DataTemplate',):
                find(self.where, node.line, 'X5', 'a resource needs an x:Key (only a Style with a TargetType, or a DataTemplate with a DataType, has one of its own)')
            elif key is not None:
                if any(k == key and h is holder for k, h, _l, _n in self.keys):
                    find(self.where, node.line, 'X5', 'the resource key %s is defined twice in the same dictionary' % key)
                self.keys.append((key, holder, node.line, node))
        for c in node.children:
            self.collect(c)

    def resource_defined(self, key, node):
        """'' when a StaticResource reference from this node finds the key, else the reason."""
        chain = [node] + list(node.ancestors())
        deferred = in_template(node) is not None
        found_later = False
        for k, holder, line, definer in self.keys:
            if k != key or holder not in chain:
                continue
            if definer in chain:
                continue                      # a resource cannot refer to itself
            if deferred or definer.order < node.order:
                return ''
            found_later = True
        if found_later:
            return 'is defined further down: WPF resolves a StaticResource while it loads, so the definition has to come first'
        m = re.match(r'^\{x:Type ([\w:.]+)\}$', key)
        if m and resolve_type(m.group(1)) and is_a(resolve_type(m.group(1)), 'System.Windows.FrameworkElement'):
            return ''                         # the style Windows itself has for a control
        return 'is not defined in this window'

    # ---- markup extensions
    def extension(self, node, raw, want_type, context):
        """Checks one {...} value. Returns the type it yields when that is known ('' otherwise)."""
        STATS['extensions'] += 1
        body = raw.strip()[1:-1].strip()
        m = re.match(r'^([\w:.]+)\s*(.*)$', body, re.S)
        if not m:
            find(self.where, node.line, 'X5', '%s: %r is not a markup extension' % (context, raw))
            return ''
        name, rest = m.group(1), m.group(2)
        ext = resolve_type(name if name.startswith('x:') else name + 'Extension') or resolve_type(name)
        if not ext:
            find(self.where, node.line, 'X5', '%s: no markup extension called %s' % (context, name))
            return ''
        args = split_top(rest) if rest else []
        positional = [a for a in args if not re.match(r'^[\w.]+\s*=', a)]
        named = [a for a in args if re.match(r'^[\w.]+\s*=', a)]
        ctors = TYPES[ext].get('ctor', [])
        if positional and ctors and not any(lo <= len(positional) <= hi for lo, hi in ctors):
            find(self.where, node.line, 'X5', '%s: %s takes %s positional argument(s), not %d' % (context, name, ' or '.join(sorted({str(hi) for _lo, hi in ctors})), len(positional)))
        short = ext.rsplit('.', 1)[-1]
        for a in named:
            pname, pval = [s.strip() for s in a.split('=', 1)]
            mem = member(ext, pname)
            if mem is None or mem[0] != 'p':
                find(self.where, node.line, 'X5', '%s: %s has no property %s' % (context, name, pname))
                continue
            if not mem[1][1] and not is_collection(mem[1][0]):
                find(self.where, node.line, 'X5', '%s: %s.%s cannot be set' % (context, name, pname))
            self.value(node, mem[1][0], pval, '%s, %s.%s' % (context, name, pname), mem[1][2:])
            if short == 'Binding' and pname == 'ElementName':
                self.element_named(node, pval, context)
            if short in ('TemplateBindingExtension',) and pname == 'Property':
                positional = [pval]
        first = positional[0] if positional else ''
        if short == 'Binding':
            self.binding_path(node, first, named, context)
        if short in ('StaticResourceExtension', 'DynamicResourceExtension'):
            key = first
            for a in named:
                if a.split('=', 1)[0].strip() == 'ResourceKey':
                    key = a.split('=', 1)[1].strip()
            if not key:
                find(self.where, node.line, 'X5', '%s: %s without a key' % (context, name))
            elif key.startswith('{'):
                inner = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', key)
                if inner:
                    if not resolve_type(inner.group(1)):
                        find(self.where, node.line, 'X5', '%s: {x:Type %s} names no WPF type' % (context, inner.group(1)))
                    elif short == 'StaticResourceExtension':
                        why = self.resource_defined('{x:Type %s}' % inner.group(1), node)
                        if why:
                            find(self.where, node.line, 'X5', '%s: the resource {x:Type %s} %s' % (context, inner.group(1), why))
                else:
                    self.extension(node, key, '', context)
            elif short == 'StaticResourceExtension':
                why = self.resource_defined(key, node)
                if why:
                    find(self.where, node.line, 'X5', '%s: the resource %s %s' % (context, key, why))
            elif key.startswith('Pl.'):
                if key[3:] not in TOKENS:
                    find(self.where, node.line, 'X10', '%s: %s is not a name of the theme table in src/05_data.ps1 (it would show nothing, without an error)' % (context, key))
            elif not any(k == key for k, _h, _l, _n in self.keys):
                find(self.where, node.line, 'X5', '%s: the DynamicResource key %s is not defined in this window (it would show nothing, without an error)' % (context, key))
        elif short == 'TypeExtension':
            if not first or not resolve_type(first):
                find(self.where, node.line, 'X5', '%s: {x:Type %s} names no WPF type' % (context, first))
            return 'System.Type'
        elif short == 'StaticExtension':
            owner, _, mem_name = first.rpartition('.')
            full = resolve_type(owner)
            if not full:
                find(self.where, node.line, 'X5', '%s: {x:Static %s}: no WPF type %s' % (context, first, owner))
            elif mem_name not in static_names(full):
                find(self.where, node.line, 'X5', '%s: {x:Static %s}: %s has no static member %s' % (context, first, owner, mem_name))
        elif short == 'TemplateBindingExtension':
            tt = target_type_of(node)
            if first and tt:
                owner, _, pn = first.rpartition('.')
                base = resolve_type(owner) if owner else tt
                if not base or (member(base, pn) is None and attached(base, pn) is None):
                    find(self.where, node.line, 'X5', '%s: {TemplateBinding %s}: %s has no such property' % (context, first, (owner or tt).rsplit('.', 1)[-1]))
        elif short == 'RelativeSource':
            if first:
                why = check_value('System.Windows.Data.RelativeSourceMode', first)
                if why:
                    find(self.where, node.line, 'X5', '%s: {RelativeSource %s}: %s %s' % (context, first, first, why))
        return ''

    def binding_path(self, node, first, named, context):
        """X13: the path of a binding whose source the XAML names."""
        args = dict((a.split('=', 1)[0].strip(), a.split('=', 1)[1].strip()) for a in named)
        path = args.get('Path', first)
        if not path or not re.match(r'^[A-Za-z_]\w*$', path):
            return                                  # no path, or one with steps or an index: not followed here
        source, what = '', ''
        rs = args.get('RelativeSource', '')
        if rs:
            inner = rs.strip()[1:-1].strip() if rs.strip().startswith('{') else rs
            parts = split_top(re.sub(r'^RelativeSource\s*', '', inner))
            pos = [a.strip() for a in parts if '=' not in a]
            kv = dict((a.split('=', 1)[0].strip(), a.split('=', 1)[1].strip()) for a in parts if '=' in a)
            mode = (pos[0] if pos else kv.get('Mode', '')) or ('FindAncestor' if 'AncestorType' in kv else '')
            if mode == 'TemplatedParent':
                t = in_template(node)
                if t is not None and t.type == 'System.Windows.Controls.ControlTemplate':
                    raw = t.attr('TargetType') or ''
                    m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', raw.strip())
                    source, what = resolve_type(m.group(1) if m else raw), 'the templated %s' % (m.group(1) if m else raw)
            elif mode == 'Self':
                source, what = node.type, 'the element itself'
            elif mode == 'FindAncestor' and 'AncestorType' in kv:
                m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', kv['AncestorType'])
                name = m.group(1) if m else kv['AncestorType']
                source, what = resolve_type(name), 'an ancestor %s' % name
        elif 'ElementName' in args:
            target = self.names.get(name_scope(node), {}).get(args['ElementName']) or self.names.get(0, {}).get(args['ElementName'])
            if target is not None:
                source, what = target.type, 'the element %s' % args['ElementName']
        if not source or source not in TYPES:
            return
        mem = member(source, path)
        if mem is None or mem[0] != 'p':
            find(self.where, node.line, 'X13', '%s: {Binding %s}: %s has no property %s (WPF would show nothing and report nothing)' % (context, path, what, path))

    def content_source(self, node):
        """X13: ContentSource of a ContentPresenter in a control template names a property of the control."""
        value = node.attr('ContentSource')
        t = in_template(node)
        if value is None or t is None or t.type != 'System.Windows.Controls.ControlTemplate':
            return
        raw = t.attr('TargetType') or ''
        m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', raw.strip())
        target = resolve_type(m.group(1) if m else raw)
        if not target:
            return
        mem = member(target, value)
        if mem is None or mem[0] != 'p':
            find(self.where, node.line, 'X13', 'ContentPresenter ContentSource="%s": %s has no property %s (the presenter would stay empty, without an error)' % (value, (m.group(1) if m else raw), value))

    def element_named(self, node, name, context):
        scope = self.names.get(name_scope(node), {})
        if name not in scope and name not in self.names.get(0, {}):
            find(self.where, node.line, 'X6', '%s: no element is named %s' % (context, name))

    def value(self, node, ptype, raw, context, flags=()):
        """Checks an attribute value against the type of its property."""
        v = raw.strip()
        if v.startswith('{}'):
            v = v[2:]
        elif v.startswith('{') and v.endswith('}'):
            self.extension(node, v, ptype, context)
            return
        elif v.startswith('{'):
            find(self.where, node.line, 'X5', '%s: %r opens a markup extension and does not close it' % (context, raw))
            return
        STATS['values'] += 1
        why = check_value(ptype, v, flags)
        if why is None:
            STATS['unchecked'] += 1
            UNCHECKED_TYPES[ptype] = UNCHECKED_TYPES.get(ptype, 0) + 1
        elif why:
            find(self.where, node.line, 'X3', '%s: "%s" %s' % (context, raw, why))

    # ---- property lookup
    def property_of(self, node, owner_type, qualified, as_setter=False):
        """('p' | 'ap' | 'e', value type, flags) for a property name as written (Prop or Owner.Prop) on a type, or None."""
        if '.' in qualified:
            owner, prop = qualified.rsplit('.', 1)
            full = resolve_type(owner)
            if not full:
                return None
            at = attached(full, prop)
            if at is not None:
                return ('ap', at, ())
            mem = member(full, prop)
            if mem is not None and mem[0] == 'p' and (as_setter or not owner_type or is_a(owner_type, mem[2]) or is_a(owner_type, full)):
                return ('p', mem[1][0], tuple(mem[1][2:]), mem[1][1])
            if mem is not None and mem[0] == 'e':
                return ('e', '', ())
            return None
        mem = member(owner_type, qualified)
        if mem is None:
            at = attached(owner_type, qualified)
            if at is not None and as_setter:
                return ('ap', at, ())
            return None
        if mem[0] == 'e':
            return ('e', '', ())
        return ('p', mem[1][0], tuple(mem[1][2:]), mem[1][1])

    # ---- one node
    def check(self, node):
        STATS['elements'] += 1
        where = self.where
        parent = node.parent
        if node.ns not in (NS_WPF, NS_X):
            find(where, node.line, 'X1', 'element %s is in a namespace this window does not use (%s)' % (node.local, node.ns or 'none'))
            return
        seen = set()
        if node.prop is not None:
            owner, prop = node.prop
            ptype = ''
            if parent is None or not parent.type:
                find(where, node.line, 'X1', '<%s> is a property element without an element around it' % node.local)
            elif not owner:
                find(where, node.line, 'X1', '<%s>: no WPF type %s' % (node.local, node.local.rsplit('.', 1)[0]))
            else:
                info = self.property_of(node, parent.type, node.local)
                if info is None or info[0] == 'e':
                    find(where, node.line, 'X2', '<%s>: %s has no property %s' % (node.local, parent.local, prop))
                else:
                    ptype = info[1]
                    if info[0] == 'p' and not is_a(parent.type, owner) and attached(owner, prop) is None:
                        find(where, node.line, 'X2', '<%s> inside <%s>: %s is not a %s' % (node.local, parent.local, parent.local, node.local.rsplit('.', 1)[0]))
                    if parent.attr(prop) is not None and '.' not in prop:
                        find(where, node.line, 'X2', '%s.%s is set as an attribute and again as an element' % (parent.local, prop))
                    kids = node.objects()
                    if ptype and not is_collection(ptype) and len(kids) > 1 and not any(k.type and is_collection(k.type) for k in kids):
                        find(where, node.line, 'X7', '<%s> takes one value and has %d' % (node.local, len(kids)))
            for ans, alocal, _v in node.attrs:
                if ans not in (NS_XML,):
                    find(where, node.line, 'X2', '<%s>: a property element cannot carry the attribute %s' % (node.local, alocal))
        else:
            if not node.type:
                find(where, node.line, 'X1', '<%s> is not a WPF class' % node.local)
            else:
                t = TYPES[node.type]
                if t['k'] == 'class' and (t.get('a') or not t.get('c')) and node.ns == NS_WPF:
                    find(where, node.line, 'X1', '<%s> cannot be created in XAML (%s)' % (node.local, 'it is abstract' if t.get('a') else 'it has no public constructor without parameters'))
                self.attributes(node, seen)
                self.content(node)
                if node.type == 'System.Windows.Controls.ControlTemplate':
                    self.template_parts(node)
                if node.type == 'System.Windows.Controls.ContentPresenter':
                    self.content_source(node)
        for c in node.children:
            self.check(c)

    def attributes(self, node, seen):
        where = self.where
        short = node.type.rsplit('.', 1)[-1]
        for ans, alocal, value in node.attrs:
            STATS['attributes'] += 1
            if ans == NS_XML:
                continue
            if ans == NS_X:
                if alocal in X_REFUSED:
                    find(where, node.line, 'X8', 'x:%s: %s, and XamlReader.Load refuses it' % (alocal, X_REFUSED[alocal]))
                elif alocal not in X_DIRECTIVES:
                    find(where, node.line, 'X2', 'x:%s is not a XAML directive' % alocal)
                elif alocal == 'Key' and value.strip().startswith('{') and not value.strip().startswith('{}'):
                    self.extension(node, value.strip(), '', 'x:Key')      # a key that is a static member, such as MenuItem.SeparatorStyleKey
                continue
            if ans not in ('', NS_WPF):
                find(where, node.line, 'X2', '%s: attribute %s is in a namespace this window does not use' % (node.local, alocal))
                continue
            context = '%s %s' % (node.local, alocal)
            if alocal in seen:
                find(where, node.line, 'X2', '%s is set twice' % context)
            seen.add(alocal)
            # Setter, Trigger and Condition: Property names a property of another type, Value has that type.
            if node.type in ('System.Windows.Setter', 'System.Windows.Trigger', 'System.Windows.Condition') and alocal in ('Property', 'Value'):
                continue
            if node.type == 'System.Windows.EventTrigger' and alocal == 'RoutedEvent':
                continue
            if alocal in ('Storyboard.TargetProperty',):
                continue
            info = self.property_of(node, node.type, alocal)
            if info is None:
                find(where, node.line, 'X2', '%s has no property %s' % (node.local, alocal))
                continue
            if info[0] == 'e':
                find(where, node.line, 'X8', '%s: %s is an event. A handler cannot be written in XAML that XamlReader.Load reads; attach it in code' % (node.local, alocal))
                continue
            if info[0] == 'p' and len(info) > 3 and not info[3] and not is_collection(info[1]):
                find(where, node.line, 'X2', '%s can only be read, not set' % context)
                continue
            self.value(node, info[1], value, context, info[2])
        if node.type in ('System.Windows.Setter', 'System.Windows.Trigger', 'System.Windows.Condition'):
            self.setter(node)
        if node.type == 'System.Windows.EventTrigger':
            self.event_trigger(node)
        path = node.attr('Storyboard.TargetProperty')
        if path is not None:
            self.storyboard_path(node, path)
        for ref in ('TargetName', 'SourceName', 'Storyboard.TargetName'):
            v = node.attr(ref)
            if v is not None and node.type != 'System.Windows.Setter':
                self.element_named(node, v, '%s %s' % (node.local, ref))

    def setter(self, node):
        STATS['setters'] += 1
        where = self.where
        short = node.type.rsplit('.', 1)[-1]
        prop = node.attr('Property')
        value = node.attr('Value')
        if prop is None:
            if short != 'Condition' or node.attr('Binding') is None:
                find(where, node.line, 'X4', '%s without a Property' % short)
            return
        owner = target_type_of(node)
        named = node.attr('TargetName') if short == 'Setter' else node.attr('SourceName')
        if named:
            scope = self.names.get(name_scope(node), {})
            target = scope.get(named)
            if target is None:
                # A Setter in the triggers of a template names an element of that template's body.
                for a in node.ancestors():
                    if a.type and any(is_a(a.type, t) for t in TEMPLATES):
                        target = self.names.get(id(a), {}).get(named)
                        break
            if target is None:
                find(where, node.line, 'X6', '%s %s="%s": no element of this template has that name' % (short, 'TargetName' if short == 'Setter' else 'SourceName', named))
                return
            owner = target.type
        if not owner and '.' not in prop:
            find(where, node.line, 'X4', '%s Property="%s": the style or template around it has no TargetType, so the property needs its class (Class.%s)' % (short, prop, prop))
            return
        info = self.property_of(node, owner, prop, as_setter=True)
        if info is None or info[0] == 'e':
            find(where, node.line, 'X4', '%s Property="%s": %s has no such property' % (short, prop, (owner or prop.rsplit('.', 1)[0]).rsplit('.', 1)[-1]))
            return
        if info[0] == 'p':
            pname = prop.rsplit('.', 1)[-1]
            ptype_owner = resolve_type(prop.rsplit('.', 1)[0]) if '.' in prop else owner
            if not is_dp(ptype_owner, pname):
                find(where, node.line, 'X4', '%s Property="%s": it is not a dependency property, and only those can be set by a style or watched by a trigger' % (short, prop))
        if value is not None:
            self.value(node, info[1], value, '%s %s' % (short, prop), info[2])
        elif short == 'Setter' and not any(c.prop is not None and c.prop[1] == 'Value' for c in node.children):
            find(where, node.line, 'X4', 'Setter Property="%s" without a Value' % prop)

    def event_trigger(self, node):
        raw = node.attr('RoutedEvent')
        if raw is None:
            find(self.where, node.line, 'X4', 'EventTrigger without a RoutedEvent')
            return
        owner = target_type_of(node)
        name = raw
        if '.' in raw:
            o, name = raw.rsplit('.', 1)
            owner = resolve_type(o)
        if not owner:
            for a in node.ancestors():
                if a.type and is_a(a.type, 'System.Windows.FrameworkElement'):
                    owner = a.type
                    break
        ok = any((name + 'Event') in TYPES[b].get('sf', {}) or name in TYPES[b].get('e', []) for b in bases(owner))
        if not ok:
            find(self.where, node.line, 'X4', 'EventTrigger RoutedEvent="%s": %s has no such event' % (raw, (owner or '?').rsplit('.', 1)[-1]))

    def storyboard_path(self, node, path):
        """(Owner.Prop).(Owner.Prop)... or Prop: each step is a property; the last one has the animated type."""
        where = self.where
        steps = re.findall(r'\(([\w.]+)\)(?:\[\d+\])?|([A-Za-z_]\w*)', path)
        if not steps or re.sub(r'\(([\w.]+)\)(?:\[\d+\])?|([A-Za-z_]\w*)|\.', '', path).strip():
            find(where, node.line, 'X9', 'Storyboard.TargetProperty="%s" is not a property path' % path)
            return
        ptype = ''
        for qualified, bare in steps:
            name = qualified or bare
            if '.' in name:
                owner, prop = name.rsplit('.', 1)
                full = resolve_type(owner)
                mem = member(full, prop) if full else None
                at = attached(full, prop) if full else None
                if mem is None and at is None:
                    find(where, node.line, 'X9', 'Storyboard.TargetProperty="%s": %s has no property %s' % (path, owner, prop))
                    return
                if mem is not None and not is_dp(full, prop):
                    find(where, node.line, 'X9', 'Storyboard.TargetProperty="%s": %s.%s is not a dependency property, so it cannot be animated' % (path, owner, prop))
                    return
                ptype = mem[1][0] if mem is not None else at
            else:
                ptype = ''
        want = {'ColorAnimation': 'Color', 'ColorAnimationUsingKeyFrames': 'Color', 'DoubleAnimation': 'double', 'DoubleAnimationUsingKeyFrames': 'double',
                'ThicknessAnimation': 'Thickness', 'ThicknessAnimationUsingKeyFrames': 'Thickness', 'PointAnimation': 'Point'}.get(node.local)
        if want and ptype and ptype.rsplit('.', 1)[-1].rstrip('?') != want:
            find(where, node.line, 'X9', 'Storyboard.TargetProperty="%s" ends at a %s, and a %s animates a %s' % (path, ptype.rsplit('.', 1)[-1], node.local, want))

    def template_parts(self, node):
        """X11: the named parts of a control template, against the parts its control looks for."""
        raw = node.attr('TargetType')
        if raw is None:
            return
        m = re.match(r'^\{\s*x:Type\s+([\w:.]+)\s*\}$', raw.strip())
        target = resolve_type(m.group(1) if m else raw)
        if not target:
            return
        wanted = {}
        for b in bases(target):
            for pname, ptype in TYPES[b].get('tp', []):
                wanted.setdefault(pname, (ptype, b))
        named = self.names.get(id(node), {})
        short = target.rsplit('.', 1)[-1]
        for pname, (ptype, owner) in sorted(wanted.items()):
            el = named.get(pname)
            if el is None:
                if (owner, pname) not in OPTIONAL_PARTS:
                    find(self.where, node.line, 'X11', 'the template of %s has no element named %s (a %s): the control looks for it by that name and does not work without it' % (short, pname, ptype.rsplit('.', 1)[-1]))
                continue
            full = resolve_type(ptype) or ptype
            if el.type and full in TYPES and not is_a(el.type, full):
                find(self.where, el.line, 'X11', '%s in the template of %s is a %s, and the control expects a %s' % (pname, short, el.local, ptype.rsplit('.', 1)[-1]))
        for pname, el in sorted(named.items()):
            if pname.startswith('PART_') and pname not in wanted:
                find(self.where, el.line, 'X11', '%s: %s looks for no part of that name (it has: %s)' % (pname, short, ', '.join(sorted(wanted)) or 'none'))

    def content(self, node):
        """X7: children that are not property elements, against the content property of the class."""
        where = self.where
        kids = node.objects()
        text = node.text.strip()
        if not kids and not text:
            return
        if any(is_a(node.type, t) for t in TEMPLATES):
            if len(kids) != 1:
                find(where, node.line, 'X7', '<%s> needs exactly one root element and has %d' % (node.local, len(kids)))
            return
        if node.type == 'System.Windows.ResourceDictionary' or is_collection(node.type) or node.ns == NS_X:
            return
        cp = content_property(node.type)
        if not cp:
            find(where, node.line, 'X7', '<%s> takes no content, and has %s' % (node.local, 'text' if text and not kids else '%d child element(s)' % len(kids)))
            return
        mem = member(node.type, cp)
        ptype = mem[1][0] if mem is not None and mem[0] == 'p' else ''
        if ptype and not is_collection(ptype):
            count = len(kids) + (1 if text else 0)
            if count > 1:
                find(where, node.line, 'X7', '<%s> takes one child (its %s) and has %d' % (node.local, cp, count))
            if node.attr(cp) is not None:
                find(where, node.line, 'X2', '%s.%s is set as an attribute and again as content' % (node.local, cp))


def check_document(text, where, first_line):
    root = parse(text, where, first_line)
    if root is None:
        return
    STATS['documents'] += 1
    doc = Doc(where, root)
    doc.collect(root)
    doc.check(root)


XAML_RE = re.compile(r"\$script:(Pl\w*Xaml)\s*=\s*@'\r?\n(.*?)\r?\n'@", re.S)
PIECE_RE = re.compile(r"\$script:(PlStylesOwn|PlStylesStock|PlChromeHead|PlChromeTail)\s*=\s*@'\r?\n(.*?)\r?\n'@", re.S)
VARIANTS = (('Own', 'PlStylesOwn', 'PlChromeHead', 'PlChromeTail'), ('Stock', 'PlStylesStock', None, None))


def read_sources():
    """(windows, pieces): name -> (file, first line, text), from the here-strings of src/*.ps1."""
    windows, pieces = {}, {}
    for path in sorted((ROOT / 'src').glob('*.ps1')):
        text = path.read_text(encoding='utf-8', errors='replace')
        for rx, into in ((XAML_RE, windows), (PIECE_RE, pieces)):
            for m in rx.finditer(text):
                into[m.group(1)] = (path.name, text.count('\n', 0, m.start(2)) + 1, m.group(2))
    return windows, pieces


def assemble(window, pieces, variant):
    """The window as New-PlWindow builds it: (text, origin of every line as (file, line))."""
    _name, styles, head, tail = variant
    fill = dict(zip(MARKERS, (styles, head, tail)))
    wfile, wfirst, wtext = window
    out, origin = [], []
    for i, line in enumerate(wtext.split('\n')):
        mark = next((k for k in MARKERS if k in line), None)
        if mark is None:
            out.append(line)
            origin.append((wfile, wfirst + i))
            continue
        piece = pieces.get(fill[mark]) if fill[mark] else None
        before, after = line.split(mark, 1)
        if piece is None:
            out.append(before + after)
            origin.append((wfile, wfirst + i))
            continue
        pfile, pfirst, ptext = piece
        plines = ptext.split('\n')
        for j, pl in enumerate(plines):
            out.append((before if j == 0 else '') + pl + (after if j == len(plines) - 1 else ''))
            origin.append((pfile, pfirst + j))
    return '\n'.join(out), origin


def check_markers(where, first_line, text):
    """X12: each marker once."""
    for mark in MARKERS:
        if text.count(mark) != 1:
            find(where, first_line, 'X12', 'the marker %s is there %d times, and New-PlWindow replaces exactly one' % (mark, text.count(mark)))


def check_sources():
    windows, pieces = read_sources()
    for need in ('PlStylesOwn', 'PlStylesStock', 'PlChromeHead', 'PlChromeTail'):
        if need not in pieces:
            find('src', 1, 'X12', 'the here-string $script:%s was not found (src/78_theme.ps1)' % need)
    for name, (wfile, wfirst, wtext) in sorted(windows.items()):
        check_markers('%s %s' % (wfile, name), wfirst, wtext)
        for variant in VARIANTS:
            text, origin = assemble(windows[name], pieces, variant)
            start = len(FINDINGS)
            check_document(text, name, 1)
            for i in range(start, len(FINDINGS)):
                _w, line, rule, msg = FINDINGS[i]
                pfile, pline = origin[min(max(line, 1), len(origin)) - 1]
                FINDINGS[i] = ('%s %s' % (pfile, name if pfile == wfile else '(base styles, as part of %s)' % name), pline, rule, msg)
    seen, unique = set(), []
    for f in FINDINGS:
        key = (f[0].split(' ')[0], f[1], f[2], f[3])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    FINDINGS[:] = unique
    check_look(windows)
    return len(windows)


# ---------------------------------------------------------------- X14: one look for every window

# The steps of spacing a window may use, in device-independent pixels.
SPACING = (0, 2, 4, 6, 8, 12, 16)
# What the implicit Button style of every window sets, and what a Button leaves to a style.
BUTTON_LOOK = {'Padding': '12,6', 'MinWidth': '80'}
BUTTON_STYLED = ('Background', 'Foreground', 'BorderBrush', 'BorderThickness', 'FontWeight', 'FontSize', 'Padding', 'MinWidth', 'MinHeight', 'Height')
# How far the content of a window, and of each tab, sits from the edge.
CONTENT_MARGIN = '12'


def walk(node):
    yield node
    for c in node.children:
        yield from walk(c)


def setters(style):
    return {c.attr('Property'): c.attr('Value') for c in style.children if c.local == 'Setter'}


def check_steps(where, line, what, value):
    if value is None or value.startswith('{'):
        return
    STATS['spacing'] = STATS.get('spacing', 0) + 1
    for part in value.split(','):
        try:
            n = float(part)
        except ValueError:
            return
        if abs(n) not in SPACING:
            find(where, line, 'X14', '%s is %s: %s is not a step of the spacing scale (%s)' % (what, value, part.strip(), ', '.join(str(s) for s in SPACING)))
            return


def check_look(windows):
    """X14 over the window definitions as written (before the base styles are put in)."""
    icons = []
    for name, (wfile, wfirst, wtext) in sorted(windows.items()):
        where = '%s %s' % (wfile, name)
        mark = len(FINDINGS)
        root = parse(wtext, where, wfirst)
        if root is None:
            del FINDINGS[mark:]
            continue
        res = next((c for c in root.children if c.local == 'Window.Resources'), None)
        styles = [c for c in (res.children if res is not None else []) if c.local == 'Style']
        implicit = [s for s in styles if s.attr('TargetType') == 'Button' and s.attr('Key', NS_X) is None]
        if len(implicit) != 1:
            find(where, wfirst, 'X14', 'a window defines one implicit Button style (TargetType="Button" without x:Key); this one has %d' % len(implicit))
        for s in implicit:
            got = setters(s)
            for prop, want in BUTTON_LOOK.items():
                if got.get(prop) != want:
                    find(where, s.line, 'X14', 'the Button style sets %s to %s; the buttons of every window have %s' % (prop, got.get(prop), want))
        for s in styles:
            if s.attr('Key', NS_X) == 'Icon':
                icons.append((where, s.line, tuple(sorted(setters(s).items()))))
        for n in walk(root):
            for ans, prop, value in n.attrs:
                if ans == '' and prop in ('Margin', 'Padding'):
                    check_steps(where, n.line, 'the %s of a %s' % (prop, n.local), value)
            if n.local == 'Setter' and n.attr('Property') in ('Margin', 'Padding'):
                check_steps(where, n.line, 'a setter of %s' % n.attr('Property'), n.attr('Value'))
            if n.local == 'Button':
                own = [prop for prop in BUTTON_STYLED if n.attr(prop) is not None]
                if own:
                    find(where, n.line, 'X14', 'a Button sets %s itself; its look comes from the Button style of the window or from a named style such as Primary' % ', '.join(own))
        tabs = [n for n in walk(root) if n.local == 'TabItem']
        for holder, what in ([(tab, 'a tab') for tab in tabs] or [(root, 'the window')]):
            body = [c for c in holder.children if '.' not in c.local]
            if body and body[0].attr('Margin') != CONTENT_MARGIN:
                find(where, body[0].line, 'X14', 'the content of %s has the margin %s; every window and tab keeps its content %s from the edge' % (what, body[0].attr('Margin'), CONTENT_MARGIN))
            primary = [n for n in walk(holder) if n.local == 'Button' and re.match(r'^\{\s*StaticResource\s+Primary\s*\}$', n.attr('Style') or '')]
            if len(primary) > 1:
                find(where, primary[1].line, 'X14', '%s has %d primary buttons (%s); one command of a tab or a dialog stands out, the others are ordinary buttons'
                     % (what, len(primary), ', '.join(n.attr('Name', NS_X) or n.attr('Content') or '?' for n in primary)))
    looks = {}
    for where, line, look in icons:
        looks.setdefault(look, []).append((where, line))
    if len(looks) > 1:
        common = max(looks, key=lambda k: len(looks[k]))
        for look, places in looks.items():
            if look != common:
                for where, line in places:
                    find(where, line, 'X14', 'the Icon style differs from the one of %s: %s instead of %s' % (looks[common][0][0], dict(look), dict(common)))


# ---------------------------------------------------------------- self-test: each rule on a seeded defect and its clean twin

def wrap(body, resources=''):
    return ('<Window xmlns="%s" xmlns:x="%s" Title="t"><Window.Resources>%s</Window.Resources><Grid>%s</Grid></Window>' % (NS_WPF, NS_X, resources, body))


SEEDS = [
    ('X1', 'an element that is no WPF class', wrap('<Buton Content="a"/>'), wrap('<Button Content="a"/>')),
    ('X1', 'an abstract class as an element', wrap('<Panel/>'), wrap('<StackPanel/>')),
    ('X2', 'a property the class does not have', wrap('<TextBlock TextWraping="Wrap"/>'), wrap('<TextBlock TextWrapping="Wrap"/>')),
    ('X2', 'an attached property its owner does not have', wrap('<Button Grid.Rows="1"/>'), wrap('<Button Grid.Row="1"/>')),
    ('X2', 'a read-only property', wrap('<Button IsPressed="True"/>'), wrap('<Button IsDefault="True"/>')),
    ('X2', 'a property set as attribute and as element', wrap('<Button Content="a"><Button.Content><TextBlock/></Button.Content></Button>'), wrap('<Button><Button.Content><TextBlock/></Button.Content></Button>')),
    ('X3', 'an enum value that does not exist', wrap('<TextBlock TextWrapping="Wrapped"/>'), wrap('<TextBlock TextWrapping="WrapWithOverflow"/>')),
    ('X3', 'a colour with five digits', wrap('<Border Background="#E8702"/>'), wrap('<Border Background="#E87024"/>')),
    ('X3', 'a thickness of three numbers', wrap('<Border Padding="1,2,3"/>'), wrap('<Border Padding="1,2,3,4"/>')),
    ('X3', 'True written as Yes', wrap('<Button IsDefault="Yes"/>'), wrap('<Button IsDefault="True"/>')),
    ('X3', 'a grid length that is none', '<Grid xmlns="%s"><Grid.RowDefinitions><RowDefinition Height="Fill"/></Grid.RowDefinitions></Grid>' % NS_WPF,
     '<Grid xmlns="%s"><Grid.RowDefinitions><RowDefinition Height="2*"/></Grid.RowDefinitions></Grid>' % NS_WPF),
    ('X3', 'a font weight that is none', wrap('<TextBlock FontWeight="Semi"/>'), wrap('<TextBlock FontWeight="SemiBold"/>')),
    ('X3', 'a column width that is none', wrap('<DataGrid><DataGrid.Columns><DataGridTextColumn Header="a" Width="Stretch"/></DataGrid.Columns></DataGrid>'),
     wrap('<DataGrid><DataGrid.Columns><DataGridTextColumn Header="a" Width="*"/><DataGridTextColumn Header="b" Width="SizeToCells"/></DataGrid.Columns></DataGrid>')),
    ('X3', 'a star with a unit', '<Grid xmlns="%s"><Grid.ColumnDefinitions><ColumnDefinition Width="*px"/></Grid.ColumnDefinitions></Grid>' % NS_WPF,
     '<Grid xmlns="%s"><Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="0.5*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="120"/></Grid.ColumnDefinitions></Grid>' % NS_WPF),
    ('X4', 'a setter for a property the target type lacks', wrap('', '<Style TargetType="Button"><Setter Property="TextWrapping" Value="Wrap"/></Style>'),
     wrap('', '<Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style>')),
    ('X3', 'a setter value of the wrong type', wrap('', '<Style TargetType="Button"><Setter Property="Padding" Value="wide"/></Style>'),
     wrap('', '<Style TargetType="Button"><Setter Property="Padding" Value="10,4"/></Style>')),
    ('X4', 'a trigger on a property that is none', wrap('', '<Style TargetType="Button"><Style.Triggers><Trigger Property="IsHovered" Value="True"><Setter Property="Opacity" Value="1"/></Trigger></Style.Triggers></Style>'),
     wrap('', '<Style TargetType="Button"><Style.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter Property="Opacity" Value="1"/></Trigger></Style.Triggers></Style>')),
    ('X5', 'a StaticResource key that is not defined', wrap('<Button Style="{StaticResource Primry}"/>', '<Style x:Key="Primary" TargetType="Button"/>'),
     wrap('<Button Style="{StaticResource Primary}"/>', '<Style x:Key="Primary" TargetType="Button"/>')),
    ('X5', 'a StaticResource used before its definition', wrap('', '<Style x:Key="B" TargetType="Button" BasedOn="{StaticResource A}"/><Style x:Key="A" TargetType="Button"/>'),
     wrap('', '<Style x:Key="A" TargetType="Button"/><Style x:Key="B" TargetType="Button" BasedOn="{StaticResource A}"/>')),
    ('X5', 'a Binding argument that is no property', wrap('<TextBlock Text="{Binding Name, Mod=OneWay}"/>'), wrap('<TextBlock Text="{Binding Name, Mode=OneWay}"/>')),
    ('X3', 'a Binding mode that is none', wrap('<TextBlock Text="{Binding Name, Mode=Once2}"/>'), wrap('<TextBlock Text="{Binding Name, Mode=OneTime}"/>')),
    ('X5', 'an x:Static member that does not exist', wrap('<Border Background="{x:Static SystemColors.WindowBrus}"/>'), wrap('<Border Background="{x:Static SystemColors.WindowBrush}"/>')),
    ('X5', 'a markup extension that is not closed', wrap('<TextBlock Text="{Binding Name"/>'), wrap('<TextBlock Text="{Binding Name}"/>')),
    ('X5', 'a resource without a key', wrap('', '<SolidColorBrush Color="#FFFFFF"/>'), wrap('', '<SolidColorBrush x:Key="W" Color="#FFFFFF"/>')),
    ('X6', 'two elements with one name', wrap('<Button x:Name="A"/><Button x:Name="A"/>'), wrap('<Button x:Name="A"/><Button x:Name="B"/>')),
    ('X6', 'a Binding to an element that is not there', wrap('<TextBlock Text="{Binding Text, ElementName=Box}"/>'), wrap('<TextBox x:Name="Box"/><TextBlock Text="{Binding Text, ElementName=Box}"/>')),
    ('X7', 'two children where one is allowed', wrap('<Border><TextBlock/><TextBlock/></Border>'), wrap('<Border><StackPanel><TextBlock/><TextBlock/></StackPanel></Border>')),
    ('X7', 'a child where none is allowed', wrap('<ProgressBar><TextBlock/></ProgressBar>'), wrap('<ProgressBar/>')),
    ('X8', 'an event handler in the XAML', wrap('<Button Click="OnClick"/>'), wrap('<Button x:Name="B"/>')),
    ('X8', 'x:Class', '<Window xmlns="%s" xmlns:x="%s" x:Class="A.B"/>' % (NS_WPF, NS_X), '<Window xmlns="%s" xmlns:x="%s"/>' % (NS_WPF, NS_X)),
    ('X9', 'a colour animation aimed at a brush', wrap('<Border x:Name="B"><Border.Triggers><EventTrigger RoutedEvent="Loaded"><BeginStoryboard><Storyboard><ColorAnimation Storyboard.TargetName="B" Storyboard.TargetProperty="(Border.Background)" To="#000000" Duration="0:0:0.2"/></Storyboard></BeginStoryboard></EventTrigger></Border.Triggers></Border>'),
     wrap('<Border x:Name="B"><Border.Triggers><EventTrigger RoutedEvent="Loaded"><BeginStoryboard><Storyboard><ColorAnimation Storyboard.TargetName="B" Storyboard.TargetProperty="(Border.Background).(SolidColorBrush.Color)" To="#000000" Duration="0:0:0.2"/></Storyboard></BeginStoryboard></EventTrigger></Border.Triggers></Border>')),
    ('X3', 'a duration that is not a time', wrap('<Border x:Name="B"><Border.Triggers><EventTrigger RoutedEvent="Loaded"><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="B" Storyboard.TargetProperty="Opacity" To="1" Duration="200ms"/></Storyboard></BeginStoryboard></EventTrigger></Border.Triggers></Border>'),
     wrap('<Border x:Name="B"><Border.Triggers><EventTrigger RoutedEvent="Loaded"><BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="B" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.2"/></Storyboard></BeginStoryboard></EventTrigger></Border.Triggers></Border>')),
    ('X3', 'path data with a letter that is no command', wrap('<Path Data="M 0 0 K 4 4"/>'), wrap('<Path Data="M 0 0 L 4 4 L 8 0"/><Path Data="M0,0 L4,4 8,0 Z"/>')),
    ('X5', 'a resource key that names a static member that is none', wrap('', '<Style x:Key="{x:Static MenuItem.SeparatorStyleKy}" TargetType="Separator"/>'),
     wrap('', '<Style x:Key="{x:Static MenuItem.SeparatorStyleKey}" TargetType="Separator"/>')),
    ('X3', 'a sort direction that is none', wrap('', '<Style TargetType="DataGridColumnHeader"><Style.Triggers><Trigger Property="SortDirection" Value="Up"><Setter Property="Opacity" Value="1"/></Trigger></Style.Triggers></Style>'),
     wrap('', '<Style TargetType="DataGridColumnHeader"><Style.Triggers><Trigger Property="SortDirection" Value="Ascending"><Setter Property="Opacity" Value="1"/></Trigger></Style.Triggers></Style>')),
    ('X10', 'a colour name that is not in the theme table', wrap('<Border Background="{DynamicResource Pl.Windw}"/>'), wrap('<Border Background="{DynamicResource Pl.Win}"/>')),
    ('X11', 'a text box template without its content host', wrap('', '<ControlTemplate x:Key="T" TargetType="TextBox"><Border><ScrollViewer x:Name="Host"/></Border></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="TextBox"><Border><ScrollViewer x:Name="PART_ContentHost"/></Border></ControlTemplate>')),
    ('X11', 'a scroll bar track that is not a Track', wrap('', '<ControlTemplate x:Key="T" TargetType="ScrollBar"><Grid><Border x:Name="PART_Track"/></Grid></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="ScrollBar"><Grid><Track x:Name="PART_Track"/></Grid></ControlTemplate>')),
    ('X11', 'a part name the control does not look for', wrap('', '<ControlTemplate x:Key="T" TargetType="ProgressBar"><Grid><Rectangle x:Name="PART_Track"/><Border x:Name="PART_Indicater"/><Border x:Name="PART_Indicator"/></Grid></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="ProgressBar"><Grid><Rectangle x:Name="PART_Track"/><Border x:Name="PART_Indicator"/></Grid></ControlTemplate>')),
    ('X11', 'a combo box template without its popup', wrap('', '<ControlTemplate x:Key="T" TargetType="ComboBox"><Grid><ItemsPresenter/></Grid></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="ComboBox"><Grid><Popup x:Name="PART_Popup"><ItemsPresenter/></Popup></Grid></ControlTemplate>')),
    ('X13', 'a binding to the templated control with a misspelt property', wrap('', '<ControlTemplate x:Key="T" TargetType="ComboBox"><Grid><Popup x:Name="PART_Popup" IsOpen="{Binding IsDropDownOpn, RelativeSource={RelativeSource TemplatedParent}}"/></Grid></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="ComboBox"><Grid><Popup x:Name="PART_Popup" IsOpen="{Binding IsDropDownOpen, RelativeSource={RelativeSource TemplatedParent}}"/></Grid></ControlTemplate>')),
    ('X13', 'a binding to an ancestor type with a misspelt property', wrap('<TextBlock Text="{Binding Titel, RelativeSource={RelativeSource AncestorType=Window}}"/>'),
     wrap('<TextBlock Text="{Binding Title, RelativeSource={RelativeSource AncestorType=Window}}"/>')),
    ('X13', 'a binding to a named element with a misspelt property', wrap('<Border x:Name="Root"/><Border MinWidth="{Binding ActualWidht, ElementName=Root}"/>'),
     wrap('<Border x:Name="Root"/><Border MinWidth="{Binding ActualWidth, ElementName=Root}"/>')),
    ('X13', 'a ContentSource the control does not have', wrap('', '<ControlTemplate x:Key="T" TargetType="TabItem"><ContentPresenter ContentSource="Heder"/></ControlTemplate>'),
     wrap('', '<ControlTemplate x:Key="T" TargetType="TabItem"><ContentPresenter ContentSource="Header"/></ControlTemplate>')),
    ('X4', 'an event trigger on an event that is none', wrap('<Border><Border.Triggers><EventTrigger RoutedEvent="Loadded"/></Border.Triggers></Border>'), wrap('<Border><Border.Triggers><EventTrigger RoutedEvent="Loaded"/></Border.Triggers></Border>')),
]


def look_windows(fault):
    """Two windows that keep X14, with one part replaced by a seeded fault (key -> text)."""
    part = {
        'button': '<Style TargetType="Button"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="8,0,0,0"/><Setter Property="MinWidth" Value="80"/></Style>',
        'button2': '',
        'icon': '<Style x:Key="Icon" TargetType="TextBlock"><Setter Property="FontSize" Value="14"/><Setter Property="Margin" Value="0,0,6,0"/></Style>',
        'root': '<DockPanel Margin="12">',
        'tab': '<Grid Margin="12">',
        'ok': '<Button Content="OK" Style="{StaticResource Primary}"/>',
        'gap': '<TextBlock Text="a" Margin="0,2,0,12"/>',
    }
    part.update(fault)
    head = '<Window xmlns="%s" xmlns:x="%s" Title="t">' % (NS_WPF, NS_X)
    primary = '<Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}"><Setter Property="FontWeight" Value="SemiBold"/></Style>'
    one = (head + '\n<Window.Resources>\n' + part['button'] + part['button2'] + '\n' + primary + '\n' + part['icon'] + '\n</Window.Resources>\n'
           + part['root'] + '\n' + part['gap'] + '\n' + part['ok'] + '\n</DockPanel>\n</Window>')
    two = (head + '\n<Window.Resources>\n<Style TargetType="Button"><Setter Property="Padding" Value="12,6"/><Setter Property="Margin" Value="0,4,8,4"/><Setter Property="MinWidth" Value="80"/></Style>\n'
           + '<Style x:Key="Icon" TargetType="TextBlock"><Setter Property="FontSize" Value="14"/><Setter Property="Margin" Value="0,0,6,0"/></Style>\n</Window.Resources>\n'
           + '<DockPanel>\n<WrapPanel DockPanel.Dock="Top" Margin="0,-4,0,8"><Button Content="b"/></WrapPanel>\n<TabControl Margin="12">\n<TabItem Header="t">' + part['tab'] + '</Grid></TabItem>\n</TabControl>\n</DockPanel>\n</Window>')
    return {'PlOneXaml': ('a.ps1', 10, one), 'PlTwoXaml': ('a.ps1', 40, two)}


LOOK_SEEDS = [
    ('a window whose buttons have another padding', {'button': '<Style TargetType="Button"><Setter Property="Padding" Value="12,7"/><Setter Property="MinWidth" Value="80"/></Style>'}),
    ('a window with a second implicit Button style', {'button2': '<Style TargetType="Button"><Setter Property="Padding" Value="12,6"/><Setter Property="MinWidth" Value="80"/></Style>'}),
    ('a Button that colours itself', {'ok': '<Button Content="OK" Background="{DynamicResource Pl.PrimaryBg}" FontWeight="SemiBold"/>'}),
    ('a margin that is not a step of the scale', {'gap': '<TextBlock Text="a" Margin="0,2,0,10"/>'}),
    ('an Icon style that differs from the other window', {'icon': '<Style x:Key="Icon" TargetType="TextBlock"><Setter Property="FontSize" Value="13"/><Setter Property="Margin" Value="0,0,6,0"/></Style>'}),
    ('a dialog whose content sits 14 from the edge', {'root': '<DockPanel Margin="14">'}),
    ('a tab whose content sits 14 from the edge', {'tab': '<Grid Margin="14">'}),
    ('a tab with two primary buttons', {'tab': '<Grid Margin="12"><Button Content="a" Style="{StaticResource Primary}"/><Button Content="b" Style="{StaticResource Primary}"/>'}),
    ('a dialog with two primary buttons', {'gap': '<Button Content="Apply" Style="{StaticResource Primary}"/>'}),
]


def selftest():
    bad = 0
    for rule, what, seeded, clean in SEEDS:
        del FINDINGS[:]
        check_document(seeded, 'seed', 1)
        hit = [f for f in FINDINGS if f[2] == rule]
        if not hit:
            bad += 1
            print('SELFTEST %s not caught: %s (findings: %s)' % (rule, what, [(f[2], f[3]) for f in FINDINGS]))
        del FINDINGS[:]
        check_document(clean, 'clean twin', 1)
        if FINDINGS:
            bad += 1
            print('SELFTEST %s: the clean twin of "%s" is reported: %s' % (rule, what, [(f[2], f[3]) for f in FINDINGS]))
    # X12 and the assembly: a window without a marker is reported, and an assembled window holds its pieces, each line with its origin.
    win = ('w.ps1', 10, '<Window xmlns="%s" xmlns:x="%s">\n<Window.Resources>\n<!--PL-BASE-STYLES-->\n</Window.Resources>\n<!--PL-FRAME-HEAD-->\n<Grid/>\n<!--PL-FRAME-TAIL-->\n</Window>' % (NS_WPF, NS_X))
    parts = {'PlStylesOwn': ('t.ps1', 100, '<Style x:Key="A" TargetType="Button"/>\n<Style x:Key="B" TargetType="Button"/>'), 'PlStylesStock': ('t.ps1', 200, '<Style x:Key="A" TargetType="Button"/>'),
             'PlChromeHead': ('t.ps1', 300, '<Border>\n<DockPanel>'), 'PlChromeTail': ('t.ps1', 400, '</DockPanel>\n</Border>')}
    seeded = 1
    del FINDINGS[:]
    check_markers('seed', 1, win[2].replace('<!--PL-FRAME-TAIL-->', ''))
    if not any(f[2] == 'X12' for f in FINDINGS):
        bad += 1
        print('SELFTEST X12 not caught: a window definition without a marker')
    del FINDINGS[:]
    check_markers('clean twin', 1, win[2])
    text, origin = assemble(win, parts, VARIANTS[0])
    check_document(text, 'clean twin', 1)
    if FINDINGS or '<Style x:Key="B"' not in text or origin[3] != ('t.ps1', 101) or origin[text.split('\n').index('<Grid/>')] != ('w.ps1', 15):
        bad += 1
        print('SELFTEST: the window assembled with the own styles is wrong: %s' % [(f[2], f[3]) for f in FINDINGS])
    del FINDINGS[:]
    text, origin = assemble(win, parts, VARIANTS[1])
    check_document(text, 'clean twin', 1)
    if FINDINGS or '<Border>' in text or '<Style x:Key="B"' in text:
        bad += 1
        print('SELFTEST: the window assembled with the stock styles is wrong: %s' % [(f[2], f[3]) for f in FINDINGS])
    look = 0
    for what, fault in LOOK_SEEDS:
        look += 1
        del FINDINGS[:]
        check_look(look_windows(fault))
        if not any(f[2] == 'X14' for f in FINDINGS):
            bad += 1
            print('SELFTEST X14 not caught: %s' % what)
    del FINDINGS[:]
    check_look(look_windows({}))
    if FINDINGS:
        bad += 1
        print('SELFTEST X14: the clean twin is reported: %s' % [(f[2], f[3]) for f in FINDINGS])
    seeded += look
    del FINDINGS[:]
    for k in STATS:
        STATS[k] = 0
    UNCHECKED_TYPES.clear()
    rules = sorted({s[0] for s in SEEDS} | {'X12', 'X14'})
    print('xamlcheck selftest: %d seeded defects over %d rules (%s), %s' % (len(SEEDS) + seeded, len(rules), ', '.join(rules), 'each caught and each clean twin passed' if not bad else '%d FAILED' % bad))
    return bad


def main():
    if selftest():
        return 1
    if '--selftest' in sys.argv:
        return 0
    if '--show' in sys.argv:
        i = sys.argv.index('--show')
        windows, pieces = read_sources()
        want = sys.argv[i + 1] if len(sys.argv) > i + 1 else ''
        variant = next((v for v in VARIANTS if len(sys.argv) > i + 2 and v[0].lower() == sys.argv[i + 2].lower()), VARIANTS[0])
        if want not in windows:
            print('no window %r; there are: %s' % (want, ', '.join(sorted(windows))))
            return 1
        text, origin = assemble(windows[want], pieces, variant)
        for n, line in enumerate(text.split('\n')):
            print('%-24s %s' % ('%s:%d' % origin[n], line))
        return 0
    docs = check_sources()
    for where, line, rule, msg in sorted(FINDINGS, key=lambda f: (f[0], f[1])):
        print('%s line %d: %s %s' % (where, line, rule, msg))
    left = ', '.join('%s x%d' % (k.rsplit('.', 1)[-1], v) for k, v in sorted(UNCHECKED_TYPES.items(), key=lambda kv: -kv[1])[:8])
    print('xamlcheck: %d windows, each as assembled with the own templates and with the stock styles (%d documents), %d elements, %d attributes, %d literal values checked against their type (%d of a type without a rule%s), %d markup extensions, %d setters and triggers, %d margins and paddings on the spacing scale; API of %d WPF types; %d finding(s)'
          % (docs, STATS['documents'], STATS['elements'], STATS['attributes'], STATS['values'] - STATS['unchecked'], STATS['unchecked'], (': ' + left) if left else '', STATS['extensions'], STATS['setters'], STATS.get('spacing', 0), len(TYPES), len(FINDINGS)))
    return 1 if FINDINGS else 0


if __name__ == '__main__':
    sys.exit(main())
