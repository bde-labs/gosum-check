# gosum-check

Offline checker for Go `go.sum` checksum formatting, module/`go.mod` pairing, conflicting hashes, and `h1:` dirhash computation.

[![Checks](https://github.com/bde-labs/gosum-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/gosum-check/actions/workflows/checks.yml) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.11+, zero dependencies):

```sh
# Run without installing on a go.sum file
uvx --from git+https://github.com/bde-labs/gosum-check gosum-check check go.sum --require-pairs

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/gosum-check
gosum-check check go.sum --require-pairs --tree module-tree.json

# Or clone the repository and run on the bundled synthetic samples
git clone https://github.com/bde-labs/gosum-check.git && cd gosum-check
python3 -B -m gosum_check check samples/ok.sum --require-pairs --tree samples/example-a-tree.json
python3 -B -m gosum_check --json hash samples/example-a-tree.json
```

Example output from `samples/ok.sum` (exits 0):

```text
summary: file=samples/ok.sum entries=8 blank_lines=0 errors=0 warnings=0 info=0
```

Example output from `samples/bad.sum` (exits 1):

```text
samples/bad.sum:1 line error: malformed go.sum: wrong number of fields 4 (go stops, except go mod tidy)
samples/bad.sum:2 hash error: content hash mismatch for example.com/a v1.0.0: go.sum has h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfA=, recomputed h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfQ=
samples/bad.sum:4 pairing error: missing go.sum entry for go.mod file
samples/bad.sum:5 line warning: not a canonical version "v1.2"
samples/bad.sum:5 line error: invalid h1 hash "h1:abc"; can never match a download
samples/bad.sum:5 pairing error: missing go.sum entry for go.mod file
samples/bad.sum:5 order info: not in go mod tidy order; Go accepts any order (first line out of place: example.com/b v1.2)
samples/bad.sum:7 conflict error: conflicting h1 hashes for golang.org/x/mod v0.43.0 (line 6 h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmg= vs line 7 h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmA=); Go checks lines in file order: it passes at the first line equal to the download and stops with a checksum mismatch at the first non-equal h1: line, so a download that equals the second line fails
summary: file=samples/bad.sum entries=7 blank_lines=0 errors=6 warnings=1 info=1
```

Example output from `hash samples/example-a-tree.json` (exits 0):

```text
example.com/a v1.0.0 h1:bnjUOPL3XLk8nD9gQ0SbNkP74zk64PqrTaQ52SNhjfQ=
example.com/a v1.0.0/go.mod h1:DhNAN5ESgofBjUyC9S2g6VCJUhcIDhtNzG+3JuOOhyg=
```

## Overview

An offline engineering demo using made-up synthetic data and two public `golang.org/x/mod v0.43.0` checksum lines. This is not a supply-chain audit. It never downloads modules, queries the checksum database, or runs `go`. A clean result does not prove a module is safe or that a download matches. Use `go mod verify` and the Go checksum database to verify real content.

Requires Python 3.11 or later. Run `bash check` for the offline tests and sample checks.

## Tree manifests and rules

Tree manifests contain a module, version, and a mapping of filenames to either UTF-8 `text` or hexadecimal `hex` bytes. They represent synthetic module trees, not downloads. Observed Go behavior, including the order dependence of conflicting hashes, was measured with go1.27.3 and may change.

Exit status is `0` when no errors are found, `1` when check errors are reported, and `2` for invalid arguments or unreadable/malformed tree or command inputs.

## References

The six derived hash test vectors follow the structure of Go's dirhash tests without official published Go hex values. Rules are based on the Go project documentation and implementation for [dirhash](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash), [module.Sort](https://pkg.go.dev/golang.org/x/mod/module#Sort), [semver.Compare](https://pkg.go.dev/golang.org/x/mod/semver#Compare), and [cmd/go/internal/modfetch](https://pkg.go.dev/cmd/go/internal/modfetch). No Go source was copied.

## Contributing

Bug reports, edge-case fixtures, and rule feedback are welcome via [Issues](https://github.com/bde-labs/gosum-check/issues) and [Discussions](https://github.com/bde-labs/gosum-check/discussions). Run `bash check` locally before opening a pull request.
