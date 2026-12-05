from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


class InputError(ValueError):
    pass


EMPTY_GO_MOD_HASH = 'h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY='
RANK = {'line': 0, 'conflict': 1, 'pairing': 2, 'order': 3, 'hash': 4}
CANONICAL = r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+incompatible)?'
SEMVER = r'v(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?)?)?'


def is_space(ch: str) -> bool:
    return ch in ' \t\n\v\f\r\x85\u00a0' or unicodedata.category(ch) in ('Zs', 'Zl', 'Zp')


def fields(line: str) -> list[str]:
    result: list[str] = []
    start = None
    for i, ch in enumerate(line):
        if is_space(ch):
            if start is not None:
                result.append(line[start:i])
                start = None
        elif start is None:
            start = i
    if start is not None:
        result.append(line[start:])
    return result


def split_version(version: str) -> tuple[str, str]:
    base, sep, rest = version.partition('/')
    return base, sep + rest


def valid_prerelease(pre: str | None) -> bool:
    return not pre or all(not (x.isascii() and x.isdigit() and len(x) > 1 and x[0] == '0') for x in pre.split('.'))


def semver_compare(a: str, b: str) -> int:
    def parse(s: str):
        m = re.fullmatch(SEMVER, s)
        if not m or not valid_prerelease(m.group(4)):
            return None
        return (tuple(x or '0' for x in m.group(1, 2, 3)), m.group(4))
    x, y = parse(a), parse(b)
    if x is None or y is None:
        return (x is not None) - (y is not None)
    def compare_digits(i: str, j: str) -> int:
        return ((len(i), i) > (len(j), j)) - ((len(i), i) < (len(j), j))
    for i, j in zip(x[0], y[0]):
        if i != j:
            return compare_digits(i, j)
    p, q = x[1], y[1]
    if p is None or q is None:
        return (p is None) - (q is None)
    for i, j in zip(p.split('.'), q.split('.')):
        if i == j:
            continue
        ni, nj = i.isdigit(), j.isdigit()
        if ni and nj:
            return compare_digits(i, j)
        if ni != nj:
            return -1 if ni else 1
        return (i > j) - (i < j)
    return (len(p.split('.')) > len(q.split('.'))) - (len(p.split('.')) < len(q.split('.')))


def compare_module_version(a: tuple[str, str], b: tuple[str, str]) -> int:
    am, bm = a[0].encode(), b[0].encode()
    if am != bm:
        return (am > bm) - (am < bm)
    av, af = split_version(a[1]); bv, bf = split_version(b[1])
    if av != bv:
        return semver_compare(av, bv)
    return (af.encode() > bf.encode()) - (af.encode() < bf.encode())


def dirhash_hash1(files: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    try:
        for name in sorted(files, key=lambda s: s.encode('utf-8')):
            if '\n' in name:
                raise InputError('filename contains a newline')
            digest.update((hashlib.sha256(files[name]).hexdigest() + '  ' + name + '\n').encode('utf-8'))
    except UnicodeError as exc:
        raise InputError('filename is not valid UTF-8') from exc
    return 'h1:' + base64.b64encode(digest.digest()).decode('ascii')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError('duplicate JSON key: ' + key)
        result[key] = value
    return result


def _constant(value):
    raise InputError('invalid JSON constant: ' + value)


def parse_tree(text: str) -> dict:
    try:
        data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
        def validate_strings(value):
            if isinstance(value, str):
                value.encode('utf-8')
            elif isinstance(value, dict):
                for k, v in value.items():
                    validate_strings(k); validate_strings(v)
            elif isinstance(value, list):
                for v in value:
                    validate_strings(v)
        validate_strings(data)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InputError('invalid tree JSON: ' + str(exc)) from exc
    if not isinstance(data, dict) or set(data) != {'module', 'version', 'files'}:
        raise InputError('tree must contain exactly module, version and files')
    module, version, source = data['module'], data['version'], data['files']
    if not isinstance(module, str) or not module or any(map(is_space, module)):
        raise InputError('invalid tree module')
    if not isinstance(version, str) or not version or '/' in version or any(map(is_space, version)):
        raise InputError('invalid tree version')
    if not isinstance(source, dict):
        raise InputError('tree files must be an object')
    files: dict[str, bytes] = {}
    for name, entry in source.items():
        if not name or '\n' in name:
            raise InputError('invalid filename')
        if not isinstance(entry, dict) or set(entry) not in ({'text'}, {'hex'}):
            raise InputError('file must contain exactly text or hex')
        if 'text' in entry:
            if not isinstance(entry['text'], str):
                raise InputError('file text must be a string')
            files[name] = entry['text'].encode('utf-8')
        else:
            val = entry['hex']
            if not isinstance(val, str) or not re.fullmatch(r'(?:[0-9A-Fa-f]{2})*', val):
                raise InputError('invalid file hex')
            files[name] = bytes.fromhex(val)
    gomod = files.get(f'{module}@{version}/go.mod')
    return {'module': module, 'version': version, 'content_hash': dirhash_hash1(files), 'go_mod_hash': dirhash_hash1({'go.mod': gomod}) if gomod is not None else None}


@dataclass
class Entry:
    line: int
    module: str
    version: str
    hash_value: str


def check_sum(text: str, path: str, trees: list[dict] | None = None, require_pairs: bool = False) -> dict:
    findings: list[dict] = []
    entries: list[Entry] = []
    blank = 0
    def emit(line: int, check: str, severity: str, message: str):
        findings.append({'file': path, 'line': line, 'check': check, 'severity': severity, 'message': message})
    lines = text.split('\n') if text else []
    if lines and lines[-1] == '':
        lines.pop()
    for number, line in enumerate(lines, 1):
        parts = fields(line)
        if not parts:
            blank += 1; emit(number, 'line', 'info', 'blank line skipped'); continue
        if len(parts) != 3:
            emit(number, 'line', 'error', f'malformed go.sum: wrong number of fields {len(parts)} (go stops, except go mod tidy)'); continue
        module, version, h = parts
        base, suffix = split_version(version)
        match = re.fullmatch(CANONICAL, base)
        if suffix not in ('', '/go.mod') or not match or not valid_prerelease(match.group(4)):
            emit(number, 'line', 'warning', f'not a canonical version "{version}"')
        if h == EMPTY_GO_MOD_HASH:
            emit(number, 'line', 'info', 'empty go.mod hash; Go drops this line'); continue
        if h.startswith('h1:'):
            encoded = h[3:]
            valid = False
            if len(encoded) == 44 and re.fullmatch(r'[A-Za-z0-9+/]{43}=', encoded):
                try:
                    raw = base64.b64decode(encoded, validate=True)
                    valid = len(raw) == 32 and base64.b64encode(raw).decode('ascii') == encoded
                except (ValueError, binascii.Error):
                    pass
            if not valid:
                emit(number, 'line', 'error', f'invalid h1 hash "{h}"; can never match a download')
        elif re.fullmatch(r'[a-z][a-z0-9]*:[!-~]+', h):
            emit(number, 'line', 'warning', 'unknown hash algorithm; Go warns, ignores it and adds an h1 line')
        else:
            emit(number, 'line', 'error', f'malformed hash field "{h}"; expected h1:<44-char-base64> or <alg>:<value>')
        entries.append(Entry(number, module, version, h))
    groups: dict[tuple[str, str], list[Entry]] = {}
    for e in entries:
        groups.setdefault((e.module, e.version), []).append(e)
    for (module, version), group in groups.items():
        seen: dict[str, int] = {}; first = None
        for e in group:
            if e.hash_value in seen:
                emit(e.line, 'conflict', 'info', f'duplicate go.sum entry (first seen on line {seen[e.hash_value]}); Go accepts it and go mod tidy removes it')
            else:
                seen[e.hash_value] = e.line
                if e.hash_value.startswith('h1:'):
                    if first is None:
                        first = e
                    else:
                        emit(e.line, 'conflict', 'error', f'conflicting h1 hashes for {module} {version} (line {first.line} {first.hash_value} vs line {e.line} {e.hash_value}); Go checks lines in file order: it passes at the first line equal to the download and stops with a checksum mismatch at the first non-equal h1: line, so a download that equals the second line fails')
    if require_pairs:
        pairs: dict[tuple[str, str], dict[str, Entry]] = {}
        for e in entries:
            base, suffix = split_version(e.version)
            if suffix in ('', '/go.mod'):
                pairs.setdefault((e.module, base), {}).setdefault(suffix, e)
        for pair in pairs.values():
            if '' in pair and '/go.mod' not in pair:
                emit(pair[''].line, 'pairing', 'error', 'missing go.sum entry for go.mod file')
            elif '/go.mod' in pair and '' not in pair:
                emit(pair['/go.mod'].line, 'pairing', 'info', 'only /go.mod entry present; normal when the module only supplies its go.mod to the build graph; a package import from it would need the content line')
    closed: set[tuple[str, str]] = set()
    for prev, curr in zip(entries, entries[1:]):
        pk, ck = (prev.module, prev.version), (curr.module, curr.version)
        if pk != ck:
            closed.add(pk)
        if compare_module_version(pk, ck) > 0 or (pk == ck and prev.hash_value.encode() > curr.hash_value.encode()) or ck in closed:
            emit(curr.line, 'order', 'info', f'not in go mod tidy order; Go accepts any order (first line out of place: {curr.module} {curr.version})'); break
    for tree in trees or []:
        module, version = tree['module'], tree['version']
        content, mod = groups.get((module, version), []), groups.get((module, version + '/go.mod'), [])
        if not content and not mod:
            emit(0, 'hash', 'warning', f'no active go.sum entry found for {module} {version}')
        for group, expected, kind in ((content, tree['content_hash'], 'content'), (mod, tree['go_mod_hash'], 'go.mod')):
            if not group:
                continue
            if expected is None:
                emit(group[0].line, 'hash', 'info', f'no go.mod file in tree for {module} {version}'); continue
            h1s = [e for e in group if e.hash_value.startswith('h1:')]
            if not h1s:
                emit(group[0].line, 'hash', 'warning', f'no h1 hash for {module} {version + ("/go.mod" if kind == "go.mod" else "")}'); continue
            for e in h1s:
                if e.hash_value != expected:
                    emit(e.line, 'hash', 'error', f'{kind} hash mismatch for {module} {version + ("/go.mod" if kind == "go.mod" else "")}: go.sum has {e.hash_value}, recomputed {expected}')
    findings.sort(key=lambda f: (f['line'], RANK[f['check']]))
    summary = {'entries': len(entries), 'blank_lines': blank, 'errors': sum(f['severity'] == 'error' for f in findings), 'warnings': sum(f['severity'] == 'warning' for f in findings), 'info': sum(f['severity'] == 'info' for f in findings)}
    return {'file': path, 'findings': findings, 'summary': summary}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='gosum-check', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    subs = parser.add_subparsers(dest='command', required=True)
    check = subs.add_parser('check', allow_abbrev=False); check.add_argument('--json', action='store_true', default=argparse.SUPPRESS)
    check.add_argument('sumfile'); check.add_argument('--tree', action='append', default=[]); check.add_argument('--require-pairs', action='store_true')
    hashing = subs.add_parser('hash', allow_abbrev=False); hashing.add_argument('--json', action='store_true', default=argparse.SUPPRESS); hashing.add_argument('tree')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    def read(path: str) -> str:
        if not path:
            raise InputError('path must not be empty')
        try:
            return Path(path).read_bytes().decode('utf-8')
        except (OSError, UnicodeError, ValueError) as exc:
            raise InputError(f'cannot read {path}: {exc}') from exc
    try:
        if args.command == 'hash':
            result = parse_tree(read(args.tree))
        else:
            raw = read(args.sumfile)
            trees = [parse_tree(read(p)) for p in args.tree]
            result = check_sum(raw, args.sumfile, trees, args.require_pairs)
    except InputError as exc:
        print(f'gosum-check: {exc}', file=sys.stderr); return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif args.command == 'hash':
        print(f"{result['module']} {result['version']} {result['content_hash']}")
        if result['go_mod_hash'] is not None:
            print(f"{result['module']} {result['version']}/go.mod {result['go_mod_hash']}")
    else:
        for f in result['findings']:
            print(f"{f['file']}:{f['line']} {f['check']} {f['severity']}: {f['message']}")
        s = result['summary']
        print(f"summary: file={args.sumfile} entries={s['entries']} blank_lines={s['blank_lines']} errors={s['errors']} warnings={s['warnings']} info={s['info']}")
    return 1 if args.command == 'check' and result['summary']['errors'] else 0
