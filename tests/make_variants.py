#!/usr/bin/env python3
"""
Writes the "variants" section of tests/corpus.json: obfuscated copies of every command case, in the ways
the command-line normalisation is meant to defeat. Both test runners read the section, so the Python
mirror (tests/test_rules.py) and the PowerShell engine (tests/Palisade.Tests.ps1) see the same cases.

  upper   whole command in upper case            rules are case-insensitive
  dash    flag dashes replaced by an en dash     normalised back to '-'
  spaces  single spaces replaced by space+tab    whitespace runs collapse
  quotes  "" inserted into the program name      empty quotes are removed
  inquotes  the program name in quotes         a quote may close the name (1.32.0): most command lines Windows
                                                records are written so
  carets  ^ between the program name's letters   removed, and 3+ carets add the 'caret' finding

A variant of a case that fires rules must still fire all of them (more is allowed: obfuscation can add
findings). A variant of a clean case must stay clean, except that the caret variant fires 'caret' only.

    python3 tests/make_variants.py      # rewrite the section after editing the command cases
"""
import json
import pathlib
import re

PATH = pathlib.Path(__file__).resolve().parent / 'corpus.json'


def first_token_span(cmd):
    m = re.match(r'\s*("[^"]+"|\S+)', cmd)
    return (m.start(1), m.end(1)) if m else None


def quotes(cmd):
    span = first_token_span(cmd)
    if not span:
        return None
    a, b = span
    tok = cmd[a:b]
    i = next((k for k in range(1, len(tok)) if tok[k - 1].isalpha() and tok[k].isalpha()), None)
    if i is None:
        return None
    return cmd[:a] + tok[:i] + '""' + tok[i:] + cmd[b:]


def inquotes(cmd):
    span = first_token_span(cmd)
    if not span or '"' in cmd[span[0]:span[1]]:
        return None
    a, b = span
    return cmd[:a] + '"' + cmd[a:b] + '"' + cmd[b:]


def carets(cmd):
    span = first_token_span(cmd)
    if not span:
        return None
    a, b = span
    tok = cmd[a:b]
    out, inserted = [], 0
    for k, ch in enumerate(tok):
        out.append(ch)
        if ch.isalpha() and k + 1 < len(tok) and tok[k + 1].isalpha():
            out.append('^')
            inserted += 1
    if inserted < 3:
        return None
    return cmd[:a] + ''.join(out) + cmd[b:]


def build(commands):
    out = []
    for c in commands:
        cmd, exp, label = c['cmd'], sorted(c['expect']), c['label']
        positive = bool(exp)
        mode = 'superset' if positive else 'exact'
        cands = [('upper', cmd.upper(), exp),
                 ('dash', re.sub(r'(^|\s)-(?=\w)', lambda m: m.group(1) + '–', cmd), exp),
                 ('spaces', cmd.replace(' ', ' \t'), exp),
                 ('quotes', quotes(cmd), exp),
                 ('inquotes', inquotes(cmd), exp)]
        cv = carets(cmd)
        if cv is not None:
            cands.append(('carets', cv, sorted(set(exp) | {'caret'})))
        for kind, v, e in cands:
            if v is None or v == cmd:
                continue
            out.append({'cmd': v, 'expect': e, 'label': '%s [%s]' % (label, kind), 'mode': mode})
    return out


def main():
    corpus = json.loads(PATH.read_text(encoding='ascii'))
    corpus['variants'] = build(corpus['commands'])
    PATH.write_bytes((json.dumps(corpus, indent=1, ensure_ascii=True, sort_keys=False) + '\n').encode('ascii'))
    print('wrote %d variants of %d command cases' % (len(corpus['variants']), len(corpus['commands'])))


if __name__ == '__main__':
    main()
