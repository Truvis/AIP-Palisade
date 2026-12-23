#!/usr/bin/env python3
"""
psbugs: syntax-tree rules for PowerShell bugs that only show up at run time.

pslint checks wiring, names and versions; psbugs looks for code that parses fine and then misbehaves.
Each rule was proven against a seeded defect (tests/psbugs_seeds.ps1) before it was run on src/.

  B1  continue / break inside a script block given to a command (ForEach-Object, Where-Object, ...) or
      outside any loop: PowerShell looks for an enclosing loop up the call stack and, finding none,
      stops the whole script or pipeline instead of skipping one item
  B2  $x -eq $null / -ne $null with $null on the right: on an array it filters instead of testing
  B3  .Count on a variable that can hold a single object (a function or pipeline result not wrapped
      in @()); Windows PowerShell 5.1 gives $null for .Count of a single [pscustomobject]
  B4  foreach over a hashtable's Keys/Values or a list while the body changes that collection
      (InvalidOperationException: collection was modified)
  B5  event handler script blocks (.Add_<Event>(...)) that read local variables of the function that
      registered them; at event time those locals are gone (no GetNewClosure)
  B6  a variable read in a function that is never assigned there, is not a parameter and has no scope
      prefix: it silently reads whatever a caller happens to have (dynamic scoping)
  B7  a method whose result is not void (StringBuilder.Append*, ArrayList.Add, HashSet.Add/Remove,
      List.Remove, Dictionary.Remove/TryAdd) used as a bare statement: its result leaks into the
      function's output
  B8  -f format strings whose placeholders exceed the arguments, or with a lone { or } (FormatException)
  B9  duplicate keys in a hashtable literal (runtime error)
  B10 .Split('ab') with a multi-character string: .NET Framework (5.1) splits on any of the characters,
      .NET (PowerShell 7) on the whole string
  B11 -split with a single regex metacharacter such as '|' or '.' (splits on everything)
  B12 Join-Path with more than two positional paths (Windows PowerShell 5.1 has no AdditionalChildPath)
  B13 -contains / -notcontains with an array literal on the right, or -in / -notin with one on the left
      (operands reversed)
  B14 RegistryKey handles opened (OpenSubKey, OpenBaseKey, CreateSubKey, OpenRemoteBaseKey) in a function
      that never closes or disposes anything, and Open-PlRegKey calls without Close-PlRegKey in a finally
  B15 a path held in a variable given to -Path (or positionally) of a file cmdlet: [ and ] are wildcards
      there, so a folder such as "Reports [old]" is not found; use -LiteralPath
  B16 output leaks: a bare call to a command or Pl function that writes objects, inside a function whose
      result is used, adds those objects to the result
  B17 $_.<member> inside a catch block that sits in a ForEach-Object / Where-Object block: there $_ is
      the error record, not the pipeline item
  B18 an assignment used as an if / while / elseif condition (= where -eq was meant)
  B19 -like / -notlike against a pattern held in a variable: [ ] * ? in data become wildcards
  B20 a function that returns its array with the unary comma (return , $list.ToArray()) called inside
      @( ) or piped onward: it hands over one object, the array itself, so @( ) yields a one-element
      array that holds the array, and the next command in a pipeline receives the whole array as $_
  B21 a string search that does not say how it compares: .IndexOf / .LastIndexOf with a text and no
      StringComparison, .StartsWith / .EndsWith without one, [string]::Compare without one, .ToUpper() and
      .ToLower(). .NET then compares by the rules of the current language: characters without weight (a soft
      hyphen, a zero-width space) are skipped, a separator followed by a combining mark is not found in
      PowerShell 7, and I is not the capital of i in Turkish. A path split or a prefix test on such an
      answer acts on another place than the one that was meant
  B22 an empty hashtable literal (@{} or [ordered]@{}), which is filled with keys later. In Windows
      PowerShell 5.1 its keys are compared by the rules of the language the process started in, without
      regard to case: two names that differ only in a character without weight are one key, so the second
      service, value or file of that name replaces the first and is never listed. New-PlMap and
      New-PlOrderedMap compare keys character by character
  B23 an array written as a statement of its own inside @( ), one per line, to build a list of rows: PowerShell
      adds the elements of each to the outer array one by one, so the rows are gone and $row[1] is a character
      of a text. A row needs the unary comma (,@( ... )), commas between the rows, or an object
  B24 a key of a hashtable literal read in another letter case than it was written ($h.isadmin for IsAdmin).
      In Windows PowerShell 5.1 the literal compares keys by the rules of the language the process started in,
      and in Turkish and Azerbaijani i and I are different letters there, so the read finds nothing
  B25 a variable assigned in a function in another letter case than a parameter of that function ($kind = ...
      where the function has param $Kind): PowerShell names ignore case, so it is the parameter, and what the
      caller passed is gone where the code below still reads it as the parameter

  python3 tools/psbugs.py                 report findings in src/*.ps1 (exit 1 if any is not allowed)
  python3 tools/psbugs.py --seeds FILE    run on a seed file and print every finding
"""
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compact  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOOPS = {'foreach_statement', 'for_statement', 'while_statement', 'do_statement', 'switch_statement'}
PIPE_BLOCK_CMDS = {'foreach-object', '%', 'where-object', '?', 'foreach', 'where', 'sort-object', 'group-object',
                   'select-object', 'measure-object', 'invoke-command', 'start-job'}
AUTOMATIC = {
    '_', 'psitem', 'true', 'false', 'null', 'args', 'input', 'this', 'matches', 'lastexitcode', 'error', 'host',
    'myinvocation', 'psscriptroot', 'pscommandpath', 'psboundparameters', 'pscmdlet', 'executioncontext',
    'erroractionpreference', 'verbosepreference', 'warningpreference', 'debugpreference', 'informationpreference',
    'progresspreference', 'confirmpreference', 'whatifpreference', 'psversiontable', 'iswindows', 'islinux',
    'ismacos', 'iscoreclr', 'home', 'pwd', 'pid', 'ofs', 'shellid', 'nestedpromptlevel', 'stacktrace', 'event',
    'eventargs', 'eventsubscriber', 'sender', 'sourceeventargs', 'pshome', 'psculture', 'psuiculture', 'profile',
    'psdefaultparametervalues', 'psemailserver', 'pssessionoption', 'maximumhistorycount', 'foreach', 'switch',
    'psdebugcontext', 'consolefilename', 'pscommandpath', 'psnativecommandargumentpassing',
}
NONVOID = {
    'stringbuilder': {'append', 'appendline', 'appendformat', 'insert', 'remove', 'replace', 'clear'},
    'arraylist': {'add'},
    'hashset': {'add', 'remove'},
    'list': {'remove'},
    'dictionary': {'remove', 'tryadd'},
    'concurrentqueue': set(),
}


def txt(src, n):
    return src[n.start_byte:n.end_byte].decode('ascii', 'replace')


def walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def var_name(t):
    """'$script:Pl' -> ('script', 'pl'); '${env:X}' -> ('env', 'x'); '$x' -> ('', 'x'); '@p' -> ('', 'p')."""
    t = t.strip()
    if t.startswith('@'):
        t = '$' + t[1:]
    if not t.startswith('$'):
        return None, None
    t = t[1:]
    if t.startswith('{') and t.endswith('}'):
        t = t[1:-1]
    if ':' in t:
        sc, nm = t.split(':', 1)
        return sc.lower(), nm.lower()
    return '', t.lower()


class Analyzer:
    def __init__(self, path, text, producers=None, countobj=None, commafns=None):
        self.producers = producers or set()
        self.countobj = countobj or set()
        self.commafns = commafns or set()
        self.path = path
        self.text = text
        self.src = text.encode('ascii', 'replace')
        self.tree = compact._parse(text)
        self.findings = []

    def add(self, rule, node, msg):
        line = node.start_point[0] + 1
        self.findings.append((rule, self.path, line, msg))

    def line_of(self, node):
        return node.start_point[0] + 1

    # ------------------------------------------------------------------ helpers
    def enclosing(self, node, types, stop=('function_statement',)):
        p = node.parent
        while p is not None:
            if p.type in types:
                return p
            if p.type in stop:
                return None
            p = p.parent
        return None

    def command_of_scriptblock(self, sbe):
        """If a script_block_expression is an argument of a command, return the command name (lowercase)."""
        p = sbe.parent
        while p is not None and p.type in ('unary_expression', 'array_literal_expression', 'command_elements'):
            if p.type == 'command_elements':
                cmd = p.parent
                if cmd is not None and cmd.type == 'command':
                    for c in cmd.children:
                        if c.type == 'command_name':
                            return txt(self.src, c).lower()
                return None
            p = p.parent
        return None

    def is_event_handler(self, sbe):
        """script_block_expression passed to .Add_Xxx(...) (WPF event registration)."""
        p = sbe.parent
        while p is not None and p.type not in ('invokation_expression', 'statement_list', 'function_statement'):
            p = p.parent
        if p is None or p.type != 'invokation_expression':
            return False
        for c in p.children:
            if c.type == 'member_name' and txt(self.src, c).startswith('Add_'):
                after = self.src[p.end_byte:p.end_byte + 20].decode('ascii', 'replace')
                return not after.startswith('.GetNewClosure')
        return False

    def functions(self):
        for n in walk(self.tree.root_node):
            if n.type == 'function_statement':
                name = None
                for c in n.children:
                    if c.type == 'function_name':
                        name = txt(self.src, c)
                yield name, n

    # ------------------------------------------------------------------ rules
    def b1_flow(self):
        for n in walk(self.tree.root_node):
            if n.type != 'flow_control_statement':
                continue
            kw = txt(self.src, n.children[0]).lower() if n.children else ''
            if kw not in ('continue', 'break'):
                continue
            p = n.parent
            verdict = None
            while p is not None:
                if p.type in LOOPS:
                    verdict = 'ok'
                    break
                if p.type == 'script_block_expression':
                    cmd = self.command_of_scriptblock(p)
                    verdict = 'pipe:' + (cmd or 'scriptblock')
                    break
                if p.type == 'function_statement':
                    verdict = 'function'
                    break
                p = p.parent
            if verdict and verdict != 'ok':
                self.add('B1', n, '%s %s' % (kw, 'outside any loop in the function' if verdict == 'function' else 'inside a script block given to ' + verdict[5:]))

    def b2_nullright(self):
        for n in walk(self.tree.root_node):
            if n.type != 'comparison_expression' or len(n.children) != 3:
                continue
            op = txt(self.src, n.children[1]).lower()
            if op not in ('-eq', '-ne', '-ieq', '-ine', '-ceq', '-cne'):
                continue
            if txt(self.src, n.children[2]).strip().lower() == '$null' and txt(self.src, n.children[0]).strip().lower() != '$null':
                self.add('B2', n, '%s %s $null: put $null on the left' % (txt(self.src, n.children[0]).strip()[:40], op))

    def assignments(self, fn):
        """name -> list of RHS texts for plain variables assigned in the function."""
        out = {}
        for n in walk(fn):
            if n.type == 'assignment_expression':
                lhs = n.children[0]
                lt = txt(self.src, lhs).strip()
                m = re.match(r'^(\[[^\]]+\]\s*)?(\$[A-Za-z_][\w]*)$', lt)
                if m:
                    rhs = n.children[2] if len(n.children) > 2 else None
                    out.setdefault(m.group(2).lower(), []).append((txt(self.src, n.children[1]).strip(), txt(self.src, rhs).strip() if rhs is not None else '', m.group(1) or ''))
        return out

    def params(self, fn):
        out = {}
        for n in walk(fn):
            if n.type == 'script_parameter':
                vt = None
                typ = ''
                for c in n.children:
                    if c.type == 'variable':
                        vt = txt(self.src, c)
                    if c.type == 'attribute_list':
                        typ = txt(self.src, c)
                if vt:
                    out[var_name(vt)[1]] = typ
        return out

    SAFE_RHS = re.compile(r'^(@\(|@\{|\[ordered\]@\{|\[pscustomobject\]@\{|New-Object\s+(-TypeName\s+)?[\'"]?System\.Collections|'
                          r'\[System\.Collections[\w.]*(?:\[[\w.,\s\[\]]*\])?\]::new\(|\[[\w.]+\[\]\]|\(?\s*New-Object\s+[\'"]?System\.Collections|'
                          r'\$\w+\.ToArray\(\)|[\'"]|\d|\[string\]|\[int\]|\[long\]|\[bool\]|\$null$|\$true$|\$false$)', re.I)

    def b3_count(self):
        for name, fn in self.functions():
            asg = self.assignments(fn)
            prm = self.params(fn)
            for n in walk(fn):
                if n.type != 'member_access':
                    continue
                kids = n.children
                if len(kids) < 3 or kids[0].type != 'variable' or txt(self.src, kids[-1]) != 'Count':
                    continue
                sc, vn = var_name(txt(self.src, kids[0]))
                if sc or vn in AUTOMATIC:
                    continue
                risky = []
                for op, rhs, cast in asg.get('$' + vn, []):
                    if cast and re.match(r'\[(object|string|int|psobject|pscustomobject)?\[\]\]|\[System\.Collections', cast, re.I):
                        continue
                    if op != '=':
                        continue
                    r = rhs.lstrip('(').strip()
                    if self.SAFE_RHS.match(r) or r.startswith('@') or ',' in r.split('|')[0] and not r.startswith('$'):
                        continue
                    if re.match(r'^\$[\w:.]+(\[[^\]]*\])?\.(Keys|Values|Split\(|ToArray\()', r) or ' -split ' in r:
                        continue
                    if re.match(r'^\$[\w:]+(\.\w+)*$', r):
                        continue  # copy of another variable: checked where that one is assigned
                    fm = re.match(r'^([A-Za-z]+-Pl\w+)', r)
                    if fm and fm.group(1).lower() in self.countobj:
                        continue  # the function returns one object with its own Count property
                    risky.append(r[:50])
                if vn in prm and not re.search(r'\[\w*(\[\]|List|Collection|Hashtable|IDictionary|array)', prm[vn], re.I) and '$' + vn not in asg:
                    risky.append('untyped parameter')
                if risky:
                    self.add('B3', n, '$%s.Count in %s, $%s may hold one object: %s' % (vn, name, vn, '; '.join(sorted(set(risky)))[:120]))

    def b4_mutate(self):
        for n in walk(self.tree.root_node):
            if n.type != 'foreach_statement':
                continue
            coll = None
            for c in n.children:
                if c.type == 'pipeline':
                    coll = txt(self.src, c).strip()
            if not coll:
                continue
            m = re.match(r'^(\$[\w:.]+?)(\.(Keys|Values))?$', coll)
            if not m:
                continue
            base = m.group(1)
            body = n.children[-1]
            btxt = txt(self.src, body)
            pat = re.escape(base) + r'(\.(Remove|Add|Clear|Insert|RemoveAt)\(|\[[^\]]+\]\s*=[^=])'
            if re.search(pat, btxt):
                self.add('B4', n, 'foreach over %s changes %s inside the loop; iterate over @(%s) instead' % (coll, base, coll))

    def scriptblock_reads(self, sbe):
        reads = []
        assigned = set()
        for x in walk(sbe):
            if x.type == 'assignment_expression':
                lt = txt(self.src, x.children[0]).strip()
                sc, vn = var_name(lt.split('.')[0].split('[')[0])
                if vn and not sc:
                    assigned.add(vn)
            if x.type == 'script_parameter':
                for c in x.children:
                    if c.type == 'variable':
                        assigned.add(var_name(txt(self.src, c))[1])
            if x.type == 'foreach_statement':
                for c in x.children:
                    if c.type == 'variable':
                        assigned.add(var_name(txt(self.src, c))[1])
                        break
        for x in walk(sbe):
            if x.type == 'variable':
                sc, vn = var_name(txt(self.src, x))
                if vn and not sc and vn not in AUTOMATIC and vn not in assigned:
                    reads.append((x, vn))
        return reads

    def b5_handlers(self):
        for name, fn in self.functions():
            local = set(k[1:] for k in self.assignments(fn).keys()) | set(self.params(fn).keys())
            for n in walk(fn):
                if n.type == 'foreach_statement':
                    for c in n.children:
                        if c.type == 'variable':
                            local.add(var_name(txt(self.src, c))[1])
                            break
            for n in walk(fn):
                if n.type != 'script_block_expression' or not self.is_event_handler(n):
                    continue
                for x, vn in self.scriptblock_reads(n):
                    if vn in local:
                        self.add('B5', x, 'event handler in %s reads $%s, a local of %s that is gone when the event fires' % (name, vn, name))

    def b6_unassigned(self):
        for name, fn in self.functions():
            known = set(self.params(fn).keys()) | set(k[1:] for k in self.assignments(fn).keys())
            body = txt(self.src, fn)
            for m in re.finditer(r'\[ref\]\s*\$(\w+)', body, re.I):
                known.add(m.group(1).lower())
            for m in re.finditer(r'-(OutVariable|ErrorVariable|PipelineVariable|WarningVariable|InformationVariable|ov|ev|pv)\s+[\'"]?(\w+)', body, re.I):
                known.add(m.group(2).lower())
            for m in re.finditer(r'(Set|New)-Variable\s+(-Name\s+)?[\'"]?(\w+)', body, re.I):
                known.add(m.group(3).lower())
            for n in walk(fn):
                if n.type in ('foreach_statement',):
                    for c in n.children:
                        if c.type == 'variable':
                            known.add(var_name(txt(self.src, c))[1])
                            break
                if n.type == 'assignment_expression':
                    lt = txt(self.src, n.children[0]).strip()
                    for mm in re.finditer(r'\$(\w+)', lt.split('=')[0]):
                        if lt.startswith('$' + mm.group(1)) and not lt.startswith('$' + mm.group(1) + '.') and not lt.startswith('$' + mm.group(1) + '['):
                            known.add(mm.group(1).lower())
                    m2 = re.match(r'^\$(\w+)\s*,\s*\$(\w+)', lt)
                    if m2:
                        known.update([m2.group(1).lower(), m2.group(2).lower()])
            seen = set()
            for n in walk(fn):
                if n.type != 'variable':
                    continue
                sc, vn = var_name(txt(self.src, n))
                if not vn or sc or vn in AUTOMATIC or vn in known or vn in seen:
                    continue
                seen.add(vn)
                self.add('B6', n, '$%s is read in %s but never assigned there and is not a parameter' % (vn, name))

    def b7_nonvoid(self):
        for name, fn in self.functions():
            types = {}
            for n in walk(fn):
                if n.type == 'assignment_expression':
                    lt = txt(self.src, n.children[0]).strip()
                    rhs = txt(self.src, n.children[2]).strip() if len(n.children) > 2 else ''
                    key = lt.lower()
                    for t, pat in (('stringbuilder', r'StringBuilder'), ('arraylist', r'Collections\.ArrayList'), ('hashset', r'HashSet'),
                                   ('list', r'Generic\.List'), ('dictionary', r'Generic\.Dictionary|ConcurrentDictionary')):
                        if re.search(r'(New-Object\s+(-TypeName\s+)?[\'"]?(System\.)?(Text\.|Collections\.(Generic\.|Concurrent\.)?)?' + pat + r'|\[(System\.)?[\w.]*' + pat + r'[^\]]*\]::new)', rhs):
                            types[key] = t
            if not types:
                continue
            for n in walk(fn):
                if n.type != 'invokation_expression':
                    continue
                kids = n.children
                target = txt(self.src, kids[0]).strip().lower() if kids else ''
                meth = None
                for c in kids:
                    if c.type == 'member_name':
                        meth = txt(self.src, c).lower()
                t = types.get(target)
                if not t or meth not in NONVOID.get(t, set()):
                    continue
                # bare statement? climb to the pipeline and make sure nothing consumes the value
                p = n.parent
                consumed = False
                chain = ('logical_expression', 'bitwise_expression', 'comparison_expression', 'additive_expression',
                         'multiplicative_expression', 'format_expression', 'range_expression', 'array_literal_expression',
                         'unary_expression', 'pipeline_chain')
                while p is not None and p.type != 'pipeline':
                    if p.type in chain:
                        if p.type != 'pipeline_chain' and len([c for c in p.children if c.is_named]) > 1:
                            consumed = True
                            break
                    elif p.type in ('cast_expression', 'assignment_expression', 'argument_list', 'member_access', 'invokation_expression',
                                    'if_statement', 'array_expression', 'parenthesized_expression', 'sub_expression', 'command_elements',
                                    'element_access', 'hash_entry'):
                        consumed = True
                        break
                    p = p.parent
                if consumed or p is None:
                    continue
                if p.parent is not None and p.parent.type in ('assignment_expression', 'if_statement', 'while_statement'):
                    continue
                ptxt = txt(self.src, p)
                if '|' in ptxt or ptxt.strip().lower().startswith('$null'):
                    continue
                self.add('B7', n, '%s.%s(...) in %s returns a value that leaks into the output; cast to [void]' % (target, meth, name))

    PLACEHOLDER = re.compile(r'\{(\d+)(,[^}:]*)?(:[^}]*)?\}')

    def b8_format(self):
        for n in walk(self.tree.root_node):
            if n.type != 'format_expression' or len(n.children) != 3 or txt(self.src, n.children[1]).lower() != '-f':
                continue
            left = txt(self.src, n.children[0]).strip()
            if not (left.startswith("'") and left.endswith("'")) and not (left.startswith('"') and left.endswith('"')):
                continue
            s = left[1:-1].replace("''", "'")
            if left.startswith('"') and re.search(r'\$\(|\$\w', s):
                continue
            stripped = s.replace('{{', '').replace('}}', '')
            idx = [int(m.group(1)) for m in self.PLACEHOLDER.finditer(stripped)]
            rest = self.PLACEHOLDER.sub('', stripped)
            if '{' in rest or '}' in rest:
                self.add('B8', n, 'format string has a lone { or }: %s' % s[:60])
            right = n.children[2]
            rt = txt(self.src, right).strip()
            if rt.startswith('@(') or rt.startswith('$') and ',' not in rt:
                continue
            argc = 1 + self.top_level_commas(right)
            if idx and max(idx) >= argc:
                self.add('B8', n, 'format string uses {%d} but only %d argument(s) follow -f' % (max(idx), argc))

    def top_level_commas(self, node):
        while node.type != 'array_literal_expression' and len([c for c in node.children if c.is_named]) == 1:
            node = [c for c in node.children if c.is_named][0]
        if node.type != 'array_literal_expression':
            return 0
        return sum(1 for c in node.children if txt(self.src, c) == ',')

    def b9_hashkeys(self):
        for n in walk(self.tree.root_node):
            if n.type != 'hash_literal_expression':
                continue
            seen = {}
            for e in walk(n):
                if e.type != 'hash_entry':
                    continue
                owner = e.parent
                while owner is not None and owner.type != 'hash_literal_expression':
                    owner = owner.parent
                if owner is None or (owner.start_byte, owner.end_byte) != (n.start_byte, n.end_byte):
                    continue
                k = e.children[0] if e.children else None
                if k is None or k.type != 'key_expression':
                    continue
                kt = txt(self.src, k).strip().strip('\'"').lower()
                if kt in seen:
                    self.add('B9', e, 'duplicate key "%s" in a hashtable literal' % kt)
                seen[kt] = True

    def b10_split(self):
        for m in re.finditer(r"\.Split\(\s*'([^']{2,})'\s*\)", self.text):
            line = self.text[:m.start()].count('\n') + 1
            self.findings.append(('B10', self.path, line, ".Split('%s') splits on each character in 5.1 but on the whole string in 7" % m.group(1)))

    def b11_regexsplit(self):
        for m in re.finditer(r"-split\s+'([|.+*?^$()\[\]{}\\])'", self.text):
            line = self.text[:m.start()].count('\n') + 1
            self.findings.append(('B11', self.path, line, "-split '%s' is a regex: escape it" % m.group(1)))

    def b12_joinpath(self):
        for n in walk(self.tree.root_node):
            if n.type != 'command':
                continue
            nm = None
            elems = None
            for c in n.children:
                if c.type == 'command_name':
                    nm = txt(self.src, c).lower()
                if c.type == 'command_elements':
                    elems = c
            if nm != 'join-path' or elems is None:
                continue
            pos = [c for c in elems.children if c.type not in ('command_argument_sep', 'command_parameter')]
            named = [c for c in elems.children if c.type == 'command_parameter']
            if len(pos) > 2 and not named:
                self.add('B12', n, 'Join-Path with %d positional paths fails in Windows PowerShell 5.1' % len(pos))

    def b13_reversed(self):
        for n in walk(self.tree.root_node):
            if n.type != 'comparison_expression' or len(n.children) != 3:
                continue
            op = txt(self.src, n.children[1]).lower()
            lt = txt(self.src, n.children[0]).strip()
            rt = txt(self.src, n.children[2]).strip()
            if op in ('-contains', '-notcontains', '-ccontains', '-cnotcontains') and (rt.startswith('@(') or re.match(r"^'[^']*'\s*,", rt)) and not (lt.startswith('@(') or ',' in lt):
                self.add('B13', n, '%s with an array on the right: did you mean -in?' % op)
            if op in ('-in', '-notin', '-cin', '-cnotin') and (lt.startswith('@(') or re.match(r"^'[^']*'\s*,", lt)):
                self.add('B13', n, '%s with an array on the left: did you mean -contains?' % op)

    def b14_reghandles(self):
        for name, fn in self.functions():
            body = txt(self.src, fn)
            returns_handle = name.lower().startswith('open-') and 'return' in body
            if not returns_handle and re.search(r'(\.|::)(OpenSubKey|OpenBaseKey|CreateSubKey|OpenRemoteBaseKey)\(', body) and not re.search(r'\.(Dispose|Close)\(\)', body):
                self.add('B14', fn, '%s opens registry keys but never closes or disposes them' % name)
            opens = sum(1 for x in walk(fn) if x.type == 'command_name' and txt(self.src, x).lower() == 'open-plregkey')
            # Close-PlRegKey, or what it does written out: the readers called most save the call (20_registry.ps1).
            closes = len(re.findall(r'finally\s*\{\s*(?:Close-PlRegKey|if\s*\((\$\w+)\.Own(?:\s+-and\s+\$null\s+-ne\s+\$\w+)?\)\s*\{\s*\$\w+\.Close\(\)\s*\})', body))
            if opens and not name.lower().startswith('open-') and closes < opens:
                self.add('B14', fn, '%s calls Open-PlRegKey %d time(s) without a matching Close-PlRegKey in a finally block' % (name, opens))

    FILE_CMDS = {'get-childitem', 'gci', 'dir', 'ls', 'get-item', 'gi', 'test-path', 'remove-item', 'ri', 'rm', 'del', 'copy-item',
                 'cp', 'copy', 'move-item', 'mv', 'move', 'get-content', 'gc', 'cat', 'type', 'set-content', 'sc', 'add-content', 'ac',
                 'resolve-path', 'rvpa', 'get-acl', 'set-acl', 'rename-item', 'ren', 'clear-content', 'get-itemproperty', 'gp',
                 'set-itemproperty', 'sp', 'new-itemproperty', 'remove-itemproperty', 'invoke-item', 'ii', 'export-csv', 'import-csv',
                 'out-file', 'start-process', 'split-path', 'push-location', 'set-location', 'cd', 'get-filehash'}

    def command_parts(self, n):
        name, elems = None, None
        for c in n.children:
            if c.type == 'command_name':
                name = txt(self.src, c)
            if c.type == 'command_elements':
                elems = c
        return name, elems

    def b15_wildcardpath(self):
        for n in walk(self.tree.root_node):
            if n.type != 'command':
                continue
            name, elems = self.command_parts(n)
            if not name or name.lower() not in self.FILE_CMDS or elems is None:
                continue
            if name.lower() in ('start-process', 'split-path', 'export-csv', 'import-csv', 'out-file', 'new-item'):
                continue
            kids = [c for c in elems.children if c.type != 'command_argument_sep']
            params = [txt(self.src, c).lower() for c in kids if c.type == 'command_parameter']
            if any(pp.startswith('-literalpath') or pp.startswith('-lp') or pp == '-pspath' for pp in params):
                continue
            # value bound to -Path, or the first positional argument
            target = None
            for i, c in enumerate(kids):
                if c.type == 'command_parameter':
                    pt = txt(self.src, c).lower().rstrip(':')
                    if pt in ('-path', '-p') and i + 1 < len(kids):
                        target = kids[i + 1]
                        break
            if target is None:
                for i, c in enumerate(kids):
                    if c.type == 'command_parameter':
                        break
                    target = c
                    break
            if target is None:
                continue
            tt = txt(self.src, target).strip()
            if not tt.startswith('$') and not tt.startswith('(') and not tt.startswith('"'):
                continue
            if tt.startswith('"') and '$' not in tt:
                continue
            self.add('B15', n, '%s %s: a path in a variable goes to -Path, where [ and ] are wildcards; use -LiteralPath' % (name, tt[:40]))

    OUTPUT_CMDS = {'new-item', 'ni', 'mkdir', 'md', 'new-itemproperty', 'start-job', 'register-objectevent', 'register-engineevent',
                   'new-psdrive', 'invoke-cimmethod', 'invoke-wmimethod', 'test-path', 'join-path', 'resolve-path', 'select-object',
                   'convertto-json', 'convertfrom-json', 'convertto-csv', 'convertfrom-csv', 'get-item', 'get-childitem',
                   'get-content', 'get-itemproperty', 'get-service', 'get-process', 'get-ciminstance', 'add-type', 'out-string',
                   'measure-object', 'sort-object', 'where-object', 'group-object', 'invoke-expression', 'invoke-restmethod',
                   'invoke-webrequest', 'new-object', 'copy-item', 'move-item', 'rename-item', 'set-item', 'set-acl',
                   'enable-windowsoptionalfeature', 'disable-windowsoptionalfeature', 'add-windowscapability', 'remove-windowscapability',
                   'set-mppreference', 'add-mppreference'}

    def count_object_functions(self):
        """Functions whose result has a usable Count: one [pscustomobject] with a Count property, or an array
        returned with the unary comma (return , <array>) on every return that has a value, which hands the
        array itself to an assignment instead of unrolling it."""
        out = set()
        for name, fn in self.functions():
            if re.search(r'return\s+\[pscustomobject\]@\{[^}]*\bCount\s*=', txt(self.src, fn)):
                out.add(name.lower())
                continue
            rets = [txt(self.src, n)[len('return'):].strip() for n in walk(fn)
                    if n.type == 'flow_control_statement' and n.children and txt(self.src, n.children[0]).lower() == 'return' and len(n.children) > 1]
            if rets and all(r.startswith(',') for r in rets):
                out.add(name.lower())
            # A dictionary is one object that has a Count of its own (New-PlMap, New-PlOrderedMap).
            if rets and all(re.match(r'^(?:\(New-Object\s+System\.Collections\.(?:Hashtable|Specialized\.OrderedDictionary)\b|\[System\.Collections\.(?:Hashtable|Specialized\.OrderedDictionary)\]::new\()', r) for r in rets):
                out.add(name.lower())
        return out

    def comma_functions(self):
        """Functions with at least one return that hands back an array with the unary comma."""
        out = set()
        for name, fn in self.functions():
            for n in walk(fn):
                if n.type == 'flow_control_statement' and n.children and txt(self.src, n.children[0]).lower() == 'return' and len(n.children) > 1:
                    if txt(self.src, n)[len('return'):].strip().startswith(','):
                        out.add(name.lower())
                        break
        return out

    def b20_nested(self):
        for n in walk(self.tree.root_node):
            if n.type != 'command':
                continue
            cn = next((c for c in n.children if c.type == 'command_name'), None)
            if cn is None or txt(self.src, cn).strip().lower() not in self.commafns:
                continue
            fn = txt(self.src, cn).strip()
            chain = n.parent
            if chain is None or chain.type != 'pipeline_chain':
                continue
            cmds = [c for c in chain.children if c.type == 'command']
            if len(cmds) > 1 and cmds[-1] is not n and cmds[-1].start_byte != n.start_byte:
                self.add('B20', n, '%s is piped onward, but it returns its array as one object (unary comma): the next command gets the whole array as $_' % fn)
                continue
            pl = chain.parent
            sl = pl.parent if pl is not None else None
            ae = sl.parent if sl is not None else None
            if len(cmds) == 1 and ae is not None and ae.type == 'array_expression' and sl.type == 'statement_list':
                self.add('B20', n, '@(%s ...) holds one element, the array itself: %s returns its array with the unary comma' % (fn, fn))

    def returning_functions(self):
        """Pl functions (in this file) that return a value with return <expr>."""
        out = set()
        for name, fn in self.functions():
            for n in walk(fn):
                if n.type == 'flow_control_statement' and n.children and txt(self.src, n.children[0]).lower() == 'return' and len(n.children) > 1:
                    out.add(name.lower())
                    break
        return out

    def b16_leaks(self, producers):
        for name, fn in self.functions():
            if name.lower() not in producers:
                continue  # only functions whose result is used: the ones that return something
            for n in walk(fn):
                if n.type != 'pipeline':
                    continue
                if n.parent is None or n.parent.type != 'statement_list':
                    continue
                holder = n.parent.parent
                if holder is not None and holder.type in ('array_expression', 'sub_expression', 'parenthesized_expression'):
                    continue
                inner = [c for c in n.children if c.is_named]
                if len(inner) != 1 or inner[0].type != 'pipeline_chain':
                    continue
                cmds = [c for c in inner[0].children if c.type == 'command']
                if not cmds or len([c for c in inner[0].children if c.is_named]) != len(cmds):
                    continue
                last, _ = self.command_parts(cmds[-1])
                first, _ = self.command_parts(cmds[0])
                if not last or not first:
                    continue
                lname = last.lower()
                if lname in ('out-null', 'out-file', 'write-host', 'write-verbose', 'write-warning', 'write-error', 'write-debug',
                             'write-information', 'set-content', 'add-content', 'export-csv', 'out-default', 'write-pllog'):
                    continue
                # the statement must not be inside a nested script block whose output goes elsewhere
                p = n.parent
                inside_sb = False
                while p is not None and p.type != 'function_statement':
                    if p.type == 'script_block_expression':
                        inside_sb = True
                        break
                    p = p.parent
                if inside_sb:
                    continue
                if lname in self.OUTPUT_CMDS or lname in producers:
                    params = txt(self.src, cmds[-1]).lower()
                    if lname in ('copy-item', 'move-item', 'rename-item', 'set-item', 'add-type') and '-passthru' not in params:
                        continue
                    if lname == 'new-object':
                        continue
                    self.add('B16', n, 'in %s, the output of %s is not captured and becomes part of what %s returns' % (name, last, name))

    def b17_catchitem(self):
        err_members = {'exception', 'invocationinfo', 'scriptstacktrace', 'categoryinfo', 'fullyqualifiederrorid', 'targetobject',
                       'errordetails', 'tostring', 'pipelineiterationinfo'}
        for n in walk(self.tree.root_node):
            if n.type != 'catch_clause':
                continue
            p = n.parent
            in_pipe = False
            while p is not None and p.type != 'function_statement':
                if p.type == 'script_block_expression':
                    cmd = self.command_of_scriptblock(p)
                    in_pipe = cmd in ('foreach-object', '%', 'where-object', '?')
                    break
                p = p.parent
            if not in_pipe:
                continue
            for x in walk(n):
                if x.type == 'member_access' and x.children and txt(self.src, x.children[0]) in ('$_', '$PSItem'):
                    mem = txt(self.src, x.children[-1]).lower()
                    if mem not in err_members:
                        self.add('B17', x, '$_.%s inside a catch in a pipeline block is the error record, not the item' % mem)

    def b18_assigncond(self):
        for n in walk(self.tree.root_node):
            if n.type not in ('if_statement', 'elseif_clause', 'while_statement'):
                continue
            for c in n.children:
                if c.type == 'pipeline':
                    inner = [x for x in c.children if x.is_named]
                    if inner and inner[0].type == 'assignment_expression':
                        op = txt(self.src, inner[0].children[1]).strip()
                        if op == '=':
                            self.add('B18', c, 'assignment used as a condition: %s' % txt(self.src, c)[:50])
                    break

    def b19_likevar(self):
        for n in walk(self.tree.root_node):
            if n.type != 'comparison_expression' or len(n.children) != 3:
                continue
            op = txt(self.src, n.children[1]).lower()
            if op not in ('-like', '-notlike', '-ilike', '-inotlike', '-clike', '-cnotlike'):
                continue
            rt = txt(self.src, n.children[2]).strip()
            if rt.startswith("'") or rt.startswith('"') and '$' not in rt:
                continue
            self.add('B19', n, '%s %s: the pattern comes from data, so [ ] * ? in it act as wildcards' % (op, rt[:40]))

    CULTURE_SEARCH = {'indexof': 'IndexOf', 'lastindexof': 'LastIndexOf', 'startswith': 'StartsWith', 'endswith': 'EndsWith'}

    def b21_culture(self):
        for n in walk(self.tree.root_node):
            if n.type != 'invokation_expression':
                continue
            meth, args, static = None, None, False
            for c in n.children:
                if c.type == 'member_name':
                    meth = txt(self.src, c)
                elif c.type == 'argument_list':
                    args = c
                elif c.type == '::':
                    static = True
            if meth is None or args is None:
                continue
            low = meth.lower()
            inner = txt(self.src, args).strip()[1:-1].strip()
            if static:
                target = txt(self.src, n.children[0]).strip().lower()
                if target in ('[string]', '[system.string]') and low == 'compare' and 'stringcomparison' not in inner.lower() and 'compareoptions' not in inner.lower():
                    self.add('B21', n, '[string]::Compare without a StringComparison compares by the rules of the current language; name one, or use [string]::CompareOrdinal')
                continue
            if low in ('toupper', 'tolower') and inner == '':
                self.add('B21', n, '.%s() follows the casing of the current language (in Turkish the capital of i is not I); use .%sInvariant()' % (meth, meth))
                continue
            if low not in self.CULTURE_SEARCH:
                continue
            if 'stringcomparison' in inner.lower():
                continue
            first = inner.split(',', 1)[0].strip().lower()
            if low in ('indexof', 'lastindexof') and (first.startswith('[char]') or first.startswith('[system.char]')):
                continue
            self.add('B21', n, '.%s(%s) compares by the rules of the current language; add [StringComparison]::Ordinal (or OrdinalIgnoreCase)' % (self.CULTURE_SEARCH[low], inner[:30]))

    MAP_MAKERS = {'new-plmap', 'new-plorderedmap'}

    def b22_emptymap(self):
        for n in walk(self.tree.root_node):
            if n.type != 'hash_literal_expression':
                continue
            if any(c.type not in ('@{', '}', 'comment') for c in n.children if c.type != 'hash_literal_body') and any(c.type == 'hash_literal_body' for c in n.children):
                continue
            body = txt(self.src, n).strip()
            if re.sub(r'\s+', '', body) != '@{}':
                continue
            ordered, up = False, n.parent
            while up is not None and re.sub(r'\s+', '', txt(self.src, up)).lower() in ('@{}', '[ordered]@{}'):
                ordered = ordered or re.sub(r'\s+', '', txt(self.src, up)).lower() == '[ordered]@{}'
                up = up.parent
            self.add('B22', n, '%s is filled later, and in Windows PowerShell 5.1 its keys are compared by the rules of a language; use (%s)' % (
                '[ordered]@{}' if ordered else '@{}', 'New-PlOrderedMap' if ordered else 'New-PlMap'))

    def b23_flattened(self):
        for n in walk(self.tree.root_node):
            if n.type != 'array_expression':
                continue
            stmts = []
            for c in n.children:
                if c.type == 'statement_list':
                    stmts = [s for s in c.children if s.is_named and s.type != 'comment']
            if len(stmts) < 2:
                continue
            rows = [s for s in stmts if re.match(r'@\(.*\)$', txt(self.src, s).strip(), re.S) and ',' in txt(self.src, s)]
            # Every statement an array literal with commas: a table of rows was meant.
            if len(rows) == len(stmts):
                self.add('B23', n, '@( ) with %d arrays as statements of their own: PowerShell adds their elements one by one, so the rows are lost; write ,@( ... ) for each row, or use objects' % len(rows))

    def script_tables(self):
        """{variable: {lower key: key}} for $script: variables assigned a hashtable literal in this file."""
        return {var: keys for (scope, var), keys in self._tables().items() if scope == 'script'}

    def _tables(self):
        out = {}
        for n in walk(self.tree.root_node):
            if n.type != 'assignment_expression':
                continue
            m = re.match(r'\$((?:script:|global:)?\w+)\s*=\s*(?:\[ordered\]\s*)?@\{', txt(self.src, n))
            if not m:
                continue
            lit = next((x for x in walk(n) if x.type == 'hash_literal_expression'), None)
            if lit is None:
                continue
            keys = {}
            for c in lit.children:
                if c.type == 'hash_literal_body':
                    for e in c.children:
                        if e.type == 'hash_entry':
                            k = txt(self.src, e.children[0]).strip('\'"')
                            keys[k.lower()] = k
            var = m.group(1).lower()
            fn = self.enclosing(n, ('function_statement',), stop=())
            scope = 'script' if var.startswith(('script:', 'global:')) else (fn.id if fn is not None else 'root')
            out.setdefault((scope, var), {}).update(keys)
        return out

    def b24_keycase(self):
        local = self._tables()
        for n in walk(self.tree.root_node):
            target = name = None
            if n.type == 'member_access':
                mn = [c for c in n.children if c.type == 'member_name']
                if mn and re.match(r'^\$(?:script:|global:)?\w+$', txt(self.src, n.children[0])):
                    target, name = txt(self.src, n.children[0]), txt(self.src, mn[0]).strip('\'"')
            elif n.type == 'element_access':
                m = re.match(r"^(\$(?:script:|global:)?\w+)\[\s*'([^']+)'\s*\]$", txt(self.src, n))
                if m:
                    target, name = m.group(1), m.group(2)
            if not name:
                continue
            var = target[1:].lower()
            if var.startswith(('script:', 'global:')):
                keys = dict(getattr(self, 'scripttables', {}).get(var, {}))
                keys.update(local.get(('script', var), {}))
            else:
                fn = self.enclosing(n, ('function_statement',), stop=())
                keys = local.get((fn.id if fn is not None else 'root', var), {})
            written = keys.get(name.lower())
            if written is not None and written != name:
                self.add('B24', n, '%s reads the key %s as %s: a hashtable literal of Windows PowerShell 5.1 compares keys by the language the process started in, where i and I can be different letters' % (target, written, name))

    def b25_paramcase(self):
        for name, fn in self.functions():
            spelled = {}
            for n in walk(fn):
                if n.type == 'script_parameter':
                    for c in n.children:
                        if c.type == 'variable':
                            sc, nm = var_name(txt(self.src, c))
                            if nm and not sc:
                                spelled[nm] = txt(self.src, c).strip()[1:]
            if not spelled:
                continue
            for n in walk(fn):
                if n.type != 'assignment_expression':
                    continue
                m = re.match(r'^(?:\[[^\]]+\]\s*)?\$([A-Za-z_]\w*)$', txt(self.src, n.children[0]).strip())
                if not m:
                    continue
                p = spelled.get(m.group(1).lower())
                if p is not None and p != m.group(1):
                    self.add('B25', n, '$%s is assigned in %s, which has the parameter $%s: PowerShell names ignore case, so this overwrites the parameter' % (m.group(1), name, p))

    def run(self):
        for r in (self.b1_flow, self.b2_nullright, self.b3_count, self.b4_mutate, self.b5_handlers, self.b6_unassigned,
                  self.b7_nonvoid, self.b8_format, self.b9_hashkeys, self.b10_split, self.b11_regexsplit, self.b12_joinpath,
                  self.b13_reversed, self.b14_reghandles, self.b15_wildcardpath, self.b17_catchitem, self.b18_assigncond,
                  self.b19_likevar, self.b20_nested, self.b21_culture, self.b22_emptymap, self.b23_flattened, self.b24_keycase,
                  self.b25_paramcase):
            r()
        self.b16_leaks(self.producers)
        return self.findings


def load_allow():
    p = ROOT / 'tools' / 'psbugs_allow.txt'
    allow = {}
    if p.exists():
        for line in p.read_text(encoding='ascii').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            key, _, why = line.partition(' # ')
            allow[key.strip()] = why.strip()
    return allow


def selftest():
    """Every Seed-B<n>Bad function must be reported under rule B<n>, and no Seed-*Good function at all."""
    f = ROOT / 'tests' / 'psbugs_seeds.ps1'
    a = Analyzer(f.name, f.read_text(encoding='ascii'))
    a.producers = a.returning_functions()
    a.countobj = a.count_object_functions()
    a.commafns = a.comma_functions()
    a.scripttables = a.script_tables()
    spans = [(fn.start_point[0] + 1, fn.end_point[0] + 1, name) for name, fn in a.functions()]
    hits = {}
    for rule, _, line, _ in a.run():
        owner = next((nm for s0, e0, nm in spans if s0 <= line <= e0), None)
        hits.setdefault(owner, set()).add(rule)
    errors = []
    for _, _, name in spans:
        m = re.match(r'^Seed-(B\d+)(Bad|Good)', name)
        if not m:
            continue
        got = hits.get(name, set())
        if m.group(2) == 'Bad' and m.group(1) not in got:
            errors.append('%s was not reported under %s' % (name, m.group(1)))
        if m.group(2) == 'Good' and got:
            errors.append('%s was reported (%s)' % (name, ', '.join(sorted(got))))
    rules = sorted({re.match(r'^Seed-(B\d+)', nm).group(1) for _, _, nm in spans if nm.startswith('Seed-')}, key=lambda x: int(x[1:]))
    return errors, rules


def main():
    if '--selftest' in sys.argv:
        errors, rules = selftest()
        for e in errors:
            print('psbugs selftest: ' + e)
        print('psbugs selftest: %d rules, each caught its seeded defect and passed its clean twin' % len(rules) if not errors else 'psbugs selftest: FAILED')
        sys.exit(1 if errors else 0)
    if '--seeds' in sys.argv:
        f = pathlib.Path(sys.argv[sys.argv.index('--seeds') + 1])
        a = Analyzer(f.name, f.read_text(encoding='ascii'))
        a.producers = a.returning_functions()
        a.countobj = a.count_object_functions()
        a.commafns = a.comma_functions()
        a.scripttables = a.script_tables()
        for rule, path, line, msg in sorted(a.run()):
            print('%s %s:%d %s' % (rule, path, line, msg))
        return
    allow = load_allow()
    findings = []
    files = sorted((ROOT / 'src').glob('*.ps1'))
    producers, countobj, commafns, scripttables = set(), set(), set(), {}
    for f in files:
        a = Analyzer(f.name, f.read_text(encoding='ascii'))
        producers |= a.returning_functions()
        countobj |= a.count_object_functions()
        commafns |= a.comma_functions()
        for var, keys in a.script_tables().items():
            scripttables.setdefault(var, {}).update(keys)
    for f in files:
        a = Analyzer(f.name, f.read_text(encoding='ascii'), producers, countobj, commafns)
        a.scripttables = scripttables
        findings.extend(a.run())
    # The test files call the same functions: a comma-returned array wrapped in @( ) there makes a test pass or
    # fail for the wrong reason. Only that rule; the seed file holds defects on purpose.
    for f in sorted((ROOT / 'tests').glob('*.ps1')):
        if f.name == 'psbugs_seeds.ps1':
            continue
        a = Analyzer('tests/' + f.name, f.read_text(encoding='utf-8'), producers, countobj, commafns)
        a.b20_nested()
        findings.extend(a.findings)
    bad, allowed = [], 0
    for rule, path, line, msg in sorted(findings, key=lambda x: (x[1], x[2], x[0])):
        key = '%s %s %s' % (rule, path, msg)
        if key in allow:
            allowed += 1
            continue
        bad.append((rule, path, line, msg))
    for rule, path, line, msg in bad:
        print('%s %s:%d %s' % (rule, path, line, msg))
    counts = {}
    for f in findings:
        counts[f[0]] = counts.get(f[0], 0) + 1
    print('psbugs: %d finding(s), %d allowed with a reason, %d open (%s)' % (
        len(findings), allowed, len(bad), ', '.join('%s %d' % (k, counts[k]) for k in sorted(counts, key=lambda x: int(x[1:]))) or 'none'))
    stale = set(allow) - set('%s %s %s' % (r, p, m) for r, p, _, m in findings)
    for s in sorted(stale):
        print('psbugs: allow entry no longer matches anything: ' + s)
    sys.exit(1 if bad or stale else 0)


if __name__ == '__main__':
    main()
