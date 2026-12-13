# CBOM Bench

Can a scanner distinguish a cryptographic operation from a reference to its name?
CBOM Bench measures that distinction with machine-verifiable source fixtures.
It runs independently of any scanner. No model or reviewer labels enter the score.

See the [research agenda and roadmap](ROADMAP.md) for the verification principles,
planned suites and next milestone.

## Run the first suite

Use Python 3.11 or newer from this checkout. There are no runtime dependencies.
Choose a fresh output directory for each run. Generation refuses to overwrite one.

```sh
python3 -m cbom_bench generate runs/demo --seed 42
python3 -m cbom_bench verify runs/demo
python3 -m cbom_bench keywords runs/demo/sources > runs/claims.json
python3 -m cbom_bench score runs/demo runs/claims.json
python3 -m unittest discover -v
```

Installing with `python3 -m pip install .` also provides the `cbom-bench` command.

The keyword baseline finds 12 genuine uses and makes 12 false claims. Expect
precision 0.5, recall 1.0 and 12 of 24 files exactly right. The mixed cases
show why scoring only whether a file contains *any* cryptography hides mistakes.

## Python hash suite v1

The scored assertion is “this file invokes this hash algorithm” under standard
Python import semantics. Each file is independent. The universe is SHA-256,
SHA-384 and SHA-512. Each algorithm gets eight cases.

| Case | Expected usage |
| --- | --- |
| Direct call | One algorithm |
| Aliased import | Same algorithm |
| Local wrapper called by the module | Same algorithm |
| Real call plus a different algorithm in a comment | Only the called algorithm |
| Comment, string literal, unused import, or removed call | None, one file each |

The seed controls filenames, identifiers and the choice of misleading names.
The suite has 24 fixed scenarios. Changing seeds does not create new semantic
coverage. Record the repository revision and seed when comparing results.

### Verification boundary

The generator writes a private manifest alongside the public sources.
The verifier checks the case matrix, seed-derived identifiers and source hashes.
It independently follows the supported imports, call expressions and wrapper
binding in the Python syntax tree. It checks the resolved standard library
operation against fixed SHA-2 digests for the bytes `abc`. It never executes
fixture source. Unsupported syntax stops scoring. Negative assertions are
valid only within this restricted language and algorithm set.

This checks source semantics and the local digest implementation. It provides
no runtime trace of the fixture, proof about arbitrary Python, or estimate of
production accuracy. Source hashes detect drift against a trusted manifest.
For independent reproduction regenerate from a pinned revision and seed.

### Connect a scanner

Give the scanner only the contents of `runs/demo/sources/`. Keep the manifest
and scoring process separate. Adapt its output to a JSON object keyed by the
exact filenames. Each value has the following shape.

```json
{
  "sha256": "replace with the lowercase SHA-256 hex digest of the input file bytes",
  "uses": ["sha256"]
}
```

The digest identifies the scanned bytes. The list contains unique usage claims
from `sha256`, `sha384`, `sha512`. Scope the adapter to those three algorithms.
Emit an empty list for a completed scan with no claims. Never convert a skipped
file or failed scan to an empty result. Missing, extra, duplicate, stale and
out-of-scope results invalidate the submission. The scorer cannot establish
whether a scanner actually processed a file from a digest alone.

### Metrics

One decision per file and algorithm gives 72 decisions. Precision is TP / (TP + FP)
and recall is TP / (TP + FN). Undefined ratios appear as JSON null. An exact file
has every expected claim and no extras. Each paired check requires both the direct
case and its transformed case to be exactly correct. An always-silent scanner
therefore earns no credit for preserving behavior. The report lists individual
disagreements for diagnosis.

## Extending the benchmark

Add independent semantic checks and deliberately broken fixtures for each new
construct. Version the suite when its meaning or case mix changes. Future work
includes cross-file calls, algorithm substitution, richer variants, and real
scanner adapters. Keep unknowns outside the scored universe and document coverage.

## License

CBOM Bench is licensed under the [Apache License, Version 2.0](LICENSE).
