#!/usr/bin/env python3
"""
Production build of Palisade: the commented source build with comments and blank lines removed.

Nothing is encoded or renamed. Comments are found with the tree-sitter PowerShell parser, so a '#'
inside a string, a here-string (XAML, CSS, JSON) or a URL is never touched, and every line inside a
multi-line string is kept byte for byte. The script-level help block at the top stays, so
Get-Help .\\Palisade.ps1 still documents the parameters.

  python3 tools/compact.py SOURCE.ps1 OUT.ps1      # write the compact build and prove it equivalent
  python3 tools/compact.py --check SOURCE.ps1 OUT.ps1

Equivalence: both files are parsed and their syntax trees are compared node by node (node type, and
the text of every leaf) with comment nodes left out. Any difference fails the build.
"""
import sys

try:
    from tree_sitter_language_pack import get_parser
except ImportError:
    sys.exit('compact: tree-sitter-language-pack 1.x is needed (2.x has no get_parser, 0.x does not parse every construct Palisade uses): pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0')

NOTICE = ('# Production build: the commented source build (Palisade.Source.ps1) with comments and blank lines removed.'
          ' Same code, checked syntax node by syntax node at build time.')


def _parse(text):
    return get_parser('powershell').parse(text.encode('ascii'))


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _protected_rows(tree):
    """Rows inside multi-line strings (here-strings): never edited."""
    rows = set()
    for n in _walk(tree.root_node):
        if n.type != 'comment' and n.child_count == 0 and n.start_point[0] != n.end_point[0]:
            rows.update(range(n.start_point[0] + 1, n.end_point[0] + 1))
    return rows


def _first_line(pieces):
    """The text up to the first line end of a stack of pieces, whose last one comes first."""
    line = []
    for p in reversed(pieces):
        n = p.find('\n')
        if n >= 0:
            line.append(p[:n])
            break
        line.append(p)
    return ''.join(line)


def _drop_first_line(pieces):
    """Takes the text up to and with the first line end off a stack of pieces."""
    while pieces:
        p = pieces.pop()
        n = p.find('\n')
        if n >= 0:
            pieces.append(p[n + 1:])
            return


def strip(text):
    """Returns text without comments (except the leading help block) and without blank lines."""
    tree = _parse(text)
    if tree.root_node.has_error:
        raise SystemExit('compact: the source build does not parse cleanly. If the source is unchanged, check the parser version: ' + 'pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0')
    spans = [(n.start_byte, n.end_byte) for n in _walk(tree.root_node) if n.type == 'comment']
    spans.sort()
    # PowerShell starts a comment only at a token boundary. If tree-sitter ever reports a comment glued to
    # the previous character (a '#' inside a bareword such as a#b), removing it could change the code,
    # and the syntax comparison below would not notice because it leaves comments out. Refuse instead.
    for s, _ in spans:
        if s > 0 and text[s - 1] not in ' \t\n':
            raise SystemExit('compact: comment at byte %d is not preceded by whitespace; check it by hand' % s)
    head_end = 0
    if spans and text[:spans[0][0]].strip() == '' and text[spans[0][0]:spans[0][1]].startswith('<#'):
        head_end = spans[0][1]
        spans = spans[1:]
    # From the last comment to the first. What stays behind a comment is kept as a stack of pieces, its first line
    # on top, so removing one costs what it touches and not a copy of the whole script.
    rest, end = [], len(text)
    for s, e in reversed(spans):
        rest.append(text[e:end])
        ls = text.rfind('\n', 0, s) + 1
        suffix = _first_line(rest)
        if not text[ls:s].strip() and not suffix.strip():
            _drop_first_line(rest)                               # the whole line(s) are comment
            end = ls
        elif not suffix.strip():
            end = len(text[ls:s].rstrip(' ')) + ls               # trailing comment
        else:
            rest.append('\n' if '\n' in text[s:e] else ' ')      # code continues after a block comment
            end = s
    out = text[:end] + ''.join(reversed(rest))
    tree = _parse(out)
    keep = _protected_rows(tree)
    lines = out.split('\n')
    head_rows = text[:head_end].count('\n')
    kept = []
    for i, line in enumerate(lines):
        if i in keep or i <= head_rows:
            kept.append(line)
        elif line.strip():
            kept.append(line.rstrip())
    out = '\n'.join(kept)
    if head_end:
        cut = out.index('#>') + 2
        out = out[:cut] + '\n' + NOTICE + out[cut:]
    if not out.endswith('\n'):
        out += '\n'
    return out


def signature(text):
    """Syntax tree without comments: (type, leaf text) pairs in document order."""
    tree = _parse(text)
    # Encoded once: node offsets are bytes, and encoding the script again for every leaf took minutes.
    data = text.encode('ascii')
    sig = []
    for n in _walk(tree.root_node):
        if n.type == 'comment':
            continue
        sig.append((n.type, data[n.start_byte:n.end_byte].decode('ascii') if n.child_count == 0 else ''))
    return sig, tree.root_node.has_error


def check(src_text, out_text):
    """Raises SystemExit unless the two scripts have identical syntax trees apart from comments."""
    a, ea = signature(src_text)
    b, eb = signature(out_text)
    if ea or eb:
        raise SystemExit('compact: parse errors (source %s, compact %s)' % (ea, eb))
    if a != b:
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                raise SystemExit('compact: syntax differs at node %d: %r vs %r' % (i, x, y))
        raise SystemExit('compact: node counts differ (%d vs %d)' % (len(a), len(b)))
    return len(a)


def main(argv):
    only_check = '--check' in argv
    args = [a for a in argv if not a.startswith('--')]
    if len(args) != 2:
        raise SystemExit(__doc__)
    src = open(args[0], 'rb').read().decode('ascii').replace('\r\n', '\n')
    if only_check:
        out = open(args[1], 'rb').read().decode('ascii').replace('\r\n', '\n')
    else:
        out = strip(src)
        open(args[1], 'wb').write(out.replace('\n', '\r\n').encode('ascii'))
    n = check(src, out)
    print('compact: %d syntax nodes identical; %d -> %d lines, %d -> %d bytes' % (
        n, src.count('\n'), out.count('\n'), len(src), len(out)))


if __name__ == '__main__':
    main(sys.argv[1:])
