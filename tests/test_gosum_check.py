from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import gosum_check as g

A = 'h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmg='
B = 'h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmA='
MOD = 'module golang.org/x/mod\n\ngo 1.26.0\n\nrequire golang.org/x/tools v0.52.0 // tagx:ignore\n'


def line(version='v1.0.0', h=A, module='example.com/a'):
    return f'{module} {version} {h}\n'


def findings(text, kind, pairs=False, trees=None):
    return [f for f in g.check_sum(text, 'test.sum', trees, pairs)['findings'] if f['check'] == kind]


def tree(files, module='example.com/a', version='v1.0.0'):
    return g.parse_tree(json.dumps({'module': module, 'version': version, 'files': files}))


class Tests(unittest.TestCase):
    def test_hash1_prefix_pair_either_order(self):
        items = [('prefix/xyz', b'data for xyz'), ('prefix/abc', b'data for abc')]
        for seq in (items, list(reversed(items))):
            self.assertEqual(g.dirhash_hash1(dict(seq)), 'h1:rLyfpGMAgqOnGE2aKOY5Xb6cOc0/YQhPjHBHBwkblhs=')

    def test_hash1_unprefixed_pair(self):
        self.assertEqual(g.dirhash_hash1({'xyz': b'data for xyz', 'abc': b'data for abc'}), 'h1:EP6WfDoQTSk9klnxcjriWJOGztueJUywHNmWeq+efB8=')

    def test_hash1_synthetic_go_mod(self):
        self.assertEqual(g.dirhash_hash1({'go.mod': b'module example.com/a\n\ngo 1.21\n'}), 'h1:DhNAN5ESgofBjUyC9S2g6VCJUhcIDhtNzG+3JuOOhyg=')

    def test_hash1_empty_file_named_empty(self):
        self.assertEqual(g.dirhash_hash1({'empty': b''}), 'h1:qeRWy81PSQtvM1POcgo/T5uzgbJ/wGDTruTnDuezfz0=')

    def test_hash1_no_files(self):
        self.assertEqual(g.dirhash_hash1({}), 'h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=')

    def test_hash1_empty_go_mod(self):
        self.assertEqual(g.dirhash_hash1({'go.mod': b''}), g.EMPTY_GO_MOD_HASH)

    def test_hash1_real_published_x_mod_go_mod(self):
        self.assertEqual(g.dirhash_hash1({'go.mod': MOD.encode()}), 'h1:4ec1JnuyBz5+FIVhg86UsA39YG8BpnrZdJYSNHmGzHY=')

    def test_hash_tree_mismatch_prints_both_hashes(self):
        good = tree({'golang.org/x/mod@v0.43.0/go.mod': {'text': MOD}}, 'golang.org/x/mod', 'v0.43.0')
        bad = tree({'golang.org/x/mod@v0.43.0/go.mod': {'text': MOD + 'x'}}, 'golang.org/x/mod', 'v0.43.0')
        s = line('v0.43.0/go.mod', good['go_mod_hash'], 'golang.org/x/mod')
        self.assertFalse(findings(s, 'hash', trees=[good]))
        f = findings(s, 'hash', trees=[bad])[0]
        self.assertEqual(f['severity'], 'error')
        self.assertIn(good['go_mod_hash'], f['message']); self.assertIn(bad['go_mod_hash'], f['message'])

    def test_hash_tree_absent_key_and_non_h1_and_missing_gomod(self):
        t = tree({})
        self.assertEqual(findings('', 'hash', trees=[t])[0]['line'], 0)
        self.assertEqual(findings(line(h='h2:abc'), 'hash', trees=[t])[0]['severity'], 'warning')
        self.assertEqual(findings(line('v1.0.0/go.mod'), 'hash', trees=[t])[0]['severity'], 'info')

    def test_hash_filename_with_newline_rejected(self):
        with self.assertRaises(g.InputError): g.dirhash_hash1({'x\ny': b''})
        with self.assertRaises(g.InputError): tree({'x\ny': {'text': ''}})

    def test_line_wrong_field_counts(self):
        for text, count in [('# comment', 2), ('// comment', 2), ('a b', 2), ('a b c d', 4)]:
            self.assertIn(f'fields {count}', findings(text, 'line')[0]['message'])

    def test_line_accepted_whitespace_and_endings(self):
        for s in (line().replace(' ', '\t'), line().replace('\n', '\r\n'), line().replace(' ', '\r'), line().rstrip('\n'), ''):
            self.assertFalse(g.check_sum(s, 'x')['findings'])
        result = g.check_sum('\n', 'x')
        self.assertEqual(result['summary']['blank_lines'], 1)
        self.assertEqual(result['findings'][0]['message'], 'blank line skipped')

    def test_line_hash_validation_branches(self):
        for h in ('h1:abc', A[:-2] + 'h=', 'bad', 'h2:a\x01'):
            self.assertEqual(findings(line(h=h), 'line')[0]['severity'], 'error')
        self.assertEqual(findings(line(h='h2:' + 'a' * 44), 'line')[0]['severity'], 'warning')
        result = g.check_sum(line(h=g.EMPTY_GO_MOD_HASH), 'x', require_pairs=True)
        self.assertEqual(result['summary']['entries'], 0)
        self.assertEqual([f['check'] for f in result['findings']], ['line'])

    def test_line_non_canonical_versions(self):
        for v in ('v1.2', 'v01.0.0', 'v1.0.0-01', 'v1.0.0+build', 'v1.0.0/extra'):
            self.assertTrue(findings(line(v), 'line'), v)
        for v in ('v1.0.0', 'v1.0.0-rc.1', 'v2.0.0+incompatible', 'v1.0.0/go.mod'):
            self.assertFalse(findings(line(v), 'line'), v)

    def test_conflict_two_h1_both_orders(self):
        for x, y in ((A, B), (B, A)):
            f = findings(line(h=x) + line(h=y), 'conflict')
            self.assertEqual(len(f), 1); self.assertEqual(f[0]['severity'], 'error')
            self.assertIn('checks lines in file order', f[0]['message'])

    def test_conflict_duplicate_and_h1_h2_non_conflict(self):
        self.assertEqual(findings(line() * 2, 'conflict')[0]['severity'], 'info')
        self.assertEqual([f['severity'] for f in findings(line(h=A) + line(h=B) * 2, 'conflict')], ['error', 'info'])
        self.assertFalse(findings(line() + line(h='h2:abc'), 'conflict'))

    def test_pairing_with_and_without_flag(self):
        for s, expected in ((line(), 'error'), (line('v1.0.0/go.mod'), 'info'), (line() + line('v1.0.0/go.mod'), None)):
            self.assertFalse(findings(s, 'pairing'))
            fs = findings(s, 'pairing', True)
            self.assertEqual(fs[0]['severity'] if fs else None, expected)

    def test_order_semver_and_tidy_rules(self):
        for versions in (('v1.2.3', 'v1.10.0'), ('v1.0.0-rc.1', 'v1.0.0'), ('invalid', 'v1.0.0'), ('v1.0.0', 'v1.0.0/go.mod')):
            self.assertFalse(findings(''.join(line(v) for v in versions), 'order'))
            self.assertTrue(findings(''.join(line(v) for v in reversed(versions)), 'order'))
        for versions in (('v2.0.0', 'v2.0.0+incompatible'), ('v2.0.0+incompatible', 'v2.0.0')):
            self.assertFalse(findings(''.join(line(v) for v in versions), 'order'))
        self.assertTrue(findings(line(h=A) + line(h=B), 'order'))
        self.assertFalse(findings(line() * 2, 'order'))
        self.assertTrue(findings(line() + line('v1.0.0+incompatible') + line(), 'order'))
        self.assertLess(g.semver_compare('v1.0.0-2', 'v1.0.0-10'), 0)
        self.assertEqual(g.semver_compare('bad', 'also-bad'), 0)

    def test_cli_samples_text_and_json_all_flag_positions(self):
        def run(*args):
            return subprocess.run([sys.executable, '-B', '-m', 'gosum_check', *args], capture_output=True, text=True)
        expected = 'summary: file=samples/ok.sum entries=8 blank_lines=0 errors=0 warnings=0 info=0\n'
        expected_json = '''{\n  "file": "samples/ok.sum",\n  "findings": [],\n  "summary": {\n    "entries": 8,\n    "blank_lines": 0,\n    "errors": 0,\n    "warnings": 0,\n    "info": 0\n  }\n}\n'''
        args = ('check', 'samples/ok.sum', '--require-pairs', '--tree', 'samples/example-a-tree.json')
        p = run(*args); self.assertEqual((p.returncode, p.stdout), (0, expected))
        for a in (('--json', *args), ('check', '--json', *args[1:])):
            p = run(*a); self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, expected_json)
        p = run('check', 'samples/bad.sum', '--require-pairs', '--tree', 'samples/example-a-tree.json')
        expected_bad = '''samples/bad.sum:1 line error: malformed go.sum: wrong number of fields 4 (go stops, except go mod tidy)
samples/bad.sum:2 hash error: content hash mismatch for example.com/a v1.0.0: go.sum has h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfA=, recomputed h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfQ=
samples/bad.sum:4 pairing error: missing go.sum entry for go.mod file
samples/bad.sum:5 line warning: not a canonical version "v1.2"
samples/bad.sum:5 line error: invalid h1 hash "h1:abc"; can never match a download
samples/bad.sum:5 pairing error: missing go.sum entry for go.mod file
samples/bad.sum:5 order info: not in go mod tidy order; Go accepts any order (first line out of place: example.com/b v1.2)
samples/bad.sum:7 conflict error: conflicting h1 hashes for golang.org/x/mod v0.43.0 (line 6 h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmg= vs line 7 h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmA=); Go checks lines in file order: it passes at the first line equal to the download and stops with a checksum mismatch at the first non-equal h1: line, so a download that equals the second line fails
summary: file=samples/bad.sum entries=7 blank_lines=0 errors=6 warnings=1 info=1
'''
        self.assertEqual((p.returncode, p.stdout), (1, expected_bad))
        expected_hash = 'example.com/a v1.0.0 h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfQ=\nexample.com/a v1.0.0/go.mod h1:DhNAN5ESgofBjUyC9S2g6VCJUhcIDhtNzG+3JuOOhyg=\n'
        expected_hash_json = '''{\n  "module": "example.com/a",\n  "version": "v1.0.0",\n  "content_hash": "h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfQ=",\n  "go_mod_hash": "h1:DhNAN5ESgofBjUyC9S2g6VCJUhcIDhtNzG+3JuOOhyg="\n}\n'''
        self.assertEqual(run('hash', 'samples/example-a-tree.json').stdout, expected_hash)
        for a in (('--json', 'hash'), ('hash', '--json')):
            p = run(*a, 'samples/example-a-tree.json'); self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, expected_hash_json)

    def test_cli_missing_options_and_invalid_inputs_exit_2(self):
        cases = [[], ['wat'], ['--bad'], ['--js', 'hash', 'samples/example-a-tree.json'], ['check'], ['check', ''], ['check', 'samples/ok.sum', '--tree'], ['check', 'samples/ok.sum', '--require-p'], ['check', 'samples/ok.sum', '--tr', 'samples/example-a-tree.json'], ['check', 'samples'], ['check', 'samples/ok.sum', '--tree', 'samples'], ['hash'], ['hash', ''], ['hash', '--js', 'samples/example-a-tree.json'], ['hash', 'missing'], ['hash', 'samples'], ['hash', 'samples/bad-tree.json']]
        for args in cases:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): rc = g.main(args)
            self.assertEqual(rc, 2, args); self.assertEqual(out.getvalue(), ''); self.assertTrue(err.getvalue())
        for args in (['--json', 'check', 'ok.sum'], ['--json', 'hash', 'example-a-tree.json']):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(Path, 'read_bytes', return_value=b'\xff\xfe\n'), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): rc = g.main(args)
            self.assertEqual(rc, 2); self.assertEqual(out.getvalue(), ''); self.assertTrue(err.getvalue())
        invalid = ['[' * 2000 + ']' * 2000, '{', '{"module":1,"module":2}', '{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}', '{"x":"\\ud800"}', '{}', '{"module":"x","version":"v","files":{},"extra":1}', json.dumps({'module': 'x', 'version': 'v', 'files': {'name\n': {'text': 'x'}}})]
        for entry in ({}, {'text': 'x', 'hex': '00'}, {'hex': 'a'}, {'hex': 'aa bb'}, {'hex': '6162\n'}):
            invalid.append(json.dumps({'module': 'x', 'version': 'v', 'files': {'x': entry}}))
        for payload in invalid:
            out, err = io.StringIO(), io.StringIO()
            with patch.object(Path, 'read_bytes', return_value=payload.encode()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err): rc = g.main(['--json', 'hash', 'tree'])
            self.assertEqual(rc, 2, payload); self.assertEqual(out.getvalue(), ''); self.assertTrue(err.getvalue())
