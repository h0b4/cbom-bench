# CBOM Bench

CBOM Bench helps you find where a cryptography bill of materials (CBOM)
scanner misses real calls or reports names that appear only in text.
Each mistake points to a small source file with an independently verified
answer. The current suites cover three SHA-2 algorithms in Python.

## Start with your question

| I want to… | Start here |
| --- | --- |
| See a scanner mistake without setting up a tool | [Run the bundled keyword scanner](#run-the-first-suite) |
| Test my scanner on calls, wrappers and misleading names | [Connect a scanner](#connect-a-scanner) |
| Check whether a scanner notices a changed call under an unchanged comment | [Run the roles suite](#python-hash-roles-v1) |
| Understand why a finding was marked wrong | [Inspect the evidence](#audit-a-run) |
| Decide whether a scanner change helped | [Compare two versions](PRODUCT.md#comparing-two-versions-today) |
| Design a new challenge | [Read the research agenda](ROADMAP.md) |

## Run the first suite

Use Python 3.11 or newer from this checkout. There are no runtime dependencies.
Choose a fresh output directory for each run. Generation refuses to overwrite one.

```sh
python3 -m cbom_bench generate runs/demo --seed 42
python3 -m cbom_bench verify runs/demo
python3 -m cbom_bench keywords runs/demo/sources > runs/claims.json
python3 -m cbom_bench score runs/demo runs/claims.json
```

Installing with `python3 -m pip install .` also provides the `cbom-bench` command.

The keyword baseline finds 12 genuine uses and makes 12 false claims. Expect
precision 0.5, recall 1.0 and 12 of 24 files exactly right. The mixed cases
show why scoring only whether a file contains *any* cryptography hides mistakes.

**Inspect one mistake.** In the score output, find a failure with
`"form": "mixed"`. Open its `path` under `runs/demo/sources/`. The algorithm
listed in `extra` appears in a comment. The scanner found the real call too,
so this false alarm costs precision while recall stays at 1.0.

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

## Python hash roles v1

Does the scanner update a usage claim when only the call changes? Run this
experiment separately from the default suite.

```sh
python3 -m cbom_bench generate runs/roles --suite python-hash-roles-v1 --seed 42
python3 -m cbom_bench verify runs/roles
python3 -m cbom_bench keywords runs/roles/sources --suite python-hash-roles-v1 > runs/roles.json
python3 -m cbom_bench score runs/roles runs/roles.json
```

Each of three groups keeps one comment fixed. The starting file calls the
algorithm named in that comment. Two more files each change just the called
algorithm. Nine files give six directed substitutions. The seed changes only
filenames. The verifier resolves the call through the syntax tree and checks
the exact three-line format, including the commented example. A mention here
means an algorithm in that comment. One algorithm can have both roles.

For example, after replacing a SHA-256 call with SHA-512, the source reads

```python
import hashlib
result = hashlib.sha512(b"abc").hexdigest()
# hashlib.sha256(b"abc").hexdigest()
```

Give only the sources to the scanner. The adapter submits the following
envelope with one row per actual filename. Both lists are required and follow
the same vocabulary and completeness rules as the first suite.

```json
{
  "suite": "python-hash-roles-v1",
  "files": {
    "example.py": {
      "sha256": "replace with the digest of the file bytes",
      "uses": ["sha512"],
      "mentions": ["sha256"]
    }
  }
}
```

Read `usage` and `mentions` separately for precision, recall and file errors.
`role_accuracy` is the fraction of files with both lists exactly right.
Each entry in `pairs` requires both lists correct before and after substitution.
The keyword baseline reports every match as usage and no mentions. Expect
usage precision 0.6, usage recall 1.0, nine missed mentions and zero passing
pairs. These scores describe only these controlled examples.

## Audit a run

After verification, an evaluator can export private evidence for either suite.
Keep this file and the manifest outside the scanner input.

```sh
python3 -m cbom_bench verify runs/roles --evidence > runs/evidence.json
```

For each discrepancy, match the filename, algorithm and role to a record.
The record identifies the source bytes, verdict and verification function.
Regenerate from the same revision and seed and rerun the command to check it.
The scorer always verifies the source again and never imports this export.

Coverage counts assertions separately for each role. For the roles suite,
each static role has nine positives and 18 bounded negatives. All 27 runtime
execution questions remain unknown because no workload ran. Those unknowns
contribute to neither precision nor recall. A malformed fixture aborts the
export. The original usage suite makes no comment classification claims.

## Extending the benchmark

Run `python3 -m unittest discover -v` to check the benchmark itself.
See the [product guide](PRODUCT.md) for user decisions and planned interfaces.

Add independent semantic checks and deliberately broken fixtures for each new
construct. Version the suite when its meaning or case mix changes. Future work
includes cross-file calls, richer variants, and real
scanner adapters. Keep unknowns outside the scored universe and document coverage.

## License

CBOM Bench is licensed under the [Apache License, Version 2.0](LICENSE).
