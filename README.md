# CBOM Bench

CBOM Bench helps you find where a cryptography bill of materials (CBOM)
scanner misses real calls or reports names that appear only in text.
Each mistake points to a small source file with an independently verified
answer. The current suites cover three SHA-2 algorithms in Python.

The CLI and offline reports work independently. The [platform specification](PLATFORM.md)
defines the planned history of scans, benchmark releases and evaluations.

## Try it in one command

From this checkout with Python 3.11 or newer, run

```sh
python3 -m cbom_bench demo
```

The demo explains one false alarm and prints the path to a self-contained
HTML report. Open it locally in a browser with JavaScript enabled. Search for
an algorithm, filter errors, select a case and expand its verification
evidence. Reports open in **Dark** mode. Select **Light** in the top bar for
a white background. Switching themes or views keeps the selected case.

- **Overview** shows exact files by scenario. Select a group to filter the case list.
  Green segments indicate exact matches. Hatched segments indicate files
  with errors. Each row represents one run.
- **Inspector** puts the source and verified claims first. Focus a case in the
  list and use the up and down arrow keys to step through results.
- **Brief** uses a compact table for reading or printing the summary.

The demo creates a fresh directory under `runs/` every time.
No additional packages, scanner, model or web server are needed.

Open **How to read this benchmark** for the scoring rules and scope.
All three views use the same scores and reference run.

## Start with your question

| I want to… | Start here |
| --- | --- |
| See a scanner mistake without setting up a tool | [Try the demo](#try-it-in-one-command) |
| Test my scanner on calls, wrappers and misleading names | [Connect a scanner](#connect-a-scanner) |
| Check a CycloneDX asset catalog against the Python suites | [Generate with CycloneDX](#generate-with-cyclonedx) |
| Check whether a scanner notices a changed call under an unchanged comment | [Run the roles suite](#python-hash-roles-v1) |
| Understand why a finding was marked wrong | [Inspect the evidence](#audit-a-run) |
| Compare scanners, releases or settings | [Compare runs](#compare-runs) |
| Understand which historical results can be compared | [Platform comparison rules](PLATFORM.md#comparison-contract) |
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

## Generate with CycloneDX

The `assets` command prints the two Python suites' shared algorithm catalog
as [CycloneDX 1.7 JSON](https://cyclonedx.org/docs/1.7/json/). To check a
catalog and generate a fresh suite from the checkout, run

```sh
mkdir -p runs
python3 -m cbom_bench assets > runs/assets.cdx.json
python3 -m cbom_bench generate runs/from-cbom --cbom runs/assets.cdx.json --seed 42
python3 -m cbom_bench verify runs/from-cbom
```

Expect 24 verified files. Add `--suite python-hash-roles-v1` to the
`generate` command with a fresh directory for the nine-file roles suite.
Omitting `--cbom` uses the same built-in asset list. Keep the catalog
outside `sources/`. Pass only the generated sources to the scanner.

The v1 generation profile reads the top-level `components` list. Supply one
`cryptographic-asset` with `cryptoProperties.assetType` set to `algorithm`
for each of SHA-256, SHA-384 and SHA-512. Names accept either `SHA-256` or
`sha256` style, case-insensitively. The generator restores the suite order.
Missing, duplicate, nested or unsupported components and family-only names
fail before generation. Optional `algorithmProperties` fields must match
the catalog.

This check covers the generation profile only. It does not validate arbitrary
BOMs or import findings. The catalog lists the algorithms to exercise. The
suite decides where to place calls, aliases, comments and decoys. The verifier
derives usage and mentions from source. See the
[platform compatibility policy](PLATFORM.md#cyclonedx-compatibility).

## Run Hoba locally

This optional example needs a Hoba CLI and local Clef at
`http://localhost:30000`. Use fresh output paths. The first command creates
both a verified usage suite and a keyword submission for comparison.

```sh
python3 -m cbom_bench demo runs/example
python3 -m cbom_bench run runs/example --hoba ../hoba-sec/.venv/bin/hoba -o runs/local
```

The built-in adapter uses the public `hoba scan` command at standard depth
with caching disabled. It passes a temporary copy of the sources only.
It retains the raw findings, normalized claims, score and HTML report in
the output directory. Keep all these artifacts private during evaluation.

The adapter treats each reported SHA-2 occurrence with a specific in-scope
algorithm as a usage claim. Repeated occurrences collapse to one claim per
file and algorithm. Other families are outside this suite. Failed chunks,
skipped files, missing results and unresolved SHA-2 variants stop the run.
The adapter uses the catalog's name mapping and excludes the out-of-scope
variants `SHA-224`, `SHA-512/224` and `SHA-512/256`.
This is an interpretation of the inventory output. Hoba does not supply a
separate comment role, so this adapter supports only the usage suite.

## Compare runs

A **run** is a named submission from one scanner with one version and set
of settings. Give each run a unique name and use the same verified suite
for all of them. A previous release, a different scanner and an experimental
configuration can all appear in one report.

This command takes a single verified suite. If the benchmark changed too,
use the [release decision guide](PLATFORM.md#a-release-decision) to choose
which build to rerun on a shared set of inputs.

### Compare a revision with its previous version

After [running the first suite](#run-the-first-suite), try a revision of
the keyword scanner that looks only at Python identifiers. This skips
strings and comments. It still sees unused imports.

```sh
python3 -m examples.keywords_code_only runs/demo/sources > runs/revised.json
python3 -m cbom_bench compare runs/demo \
  --run "Keywords original=runs/claims.json" \
  --run "Keywords revised=runs/revised.json" \
  --reference "Keywords original" \
  --purpose "Does skipping comments and strings remove false alarms while preserving real calls?" \
  -o runs/versions.html
```

The revision removes nine false alarms and keeps all 12 real calls.
Select **9** under **Fixed** to see which files improved. The three
**Persistent** errors are unused imports.

### Include more runs

Repeat `--run NAME=PATH` for every additional submission. For example,
after the revision example and the optional [Hoba run](#run-hoba-locally),
include Hoba on the same seed 42 inputs.

```sh
python3 -m cbom_bench compare runs/demo \
  --run "Keywords original=runs/claims.json" \
  --run "Keywords revised=runs/revised.json" \
  --run "Hoba=runs/local/claims.json" \
  --reference "Keywords revised" \
  --purpose "Which runs distinguish calls from comments, strings and unused imports?" \
  -o runs/changes.html
```

Each run is scored against the independently verified source. An incomplete
submission or a mismatched file digest stops the comparison. Record exact
versions and settings with your submissions. Labels and `--purpose` provide
context for readers and have no effect on scores.

The **reference run** defaults to the first named input. Use the picker
in any view to switch it. Read each row relative to that reference.

- **New** counts errors in the row that the reference avoided.
- **Fixed** counts reference errors the row avoided.
- **Persistent** counts errors both made.

Each error concerns one algorithm and role in one file. Select a change
count to inspect the affected files. A file can have several errors.
In Inspector, **Runs disagree** finds files with differing claims.
**Every run has errors** finds shared trouble spots even when all runs agree.

Omit `-o` and `--purpose` for JSON. The output includes the suite, seed,
reference and ordered runs. Each run contains its label, metrics and changes
(`fixed`, `new`, `unchanged`). The reference has `changes: null`.
The original `compare SUITE BEFORE.json AFTER.json` shorthand still produces
the original two-file JSON using the same calculations.

### Walk through a comparison

1. **Read precision and recall together.** A scanner finding 12 real calls
   among 18 claims has 66.7% precision. If there are 12 real calls in the
   suite, that same run has 100% recall. It found everything and raised six
   false alarms.
2. **Find the pattern.** Read down a scenario column. A run scoring `3/3`
   got all three files right. A run scoring `0/3` made errors in all three.
   Select the scenario to see what changed in the source.
3. **Check an example.** Open a string literal in Inspector. The name
   `hashlib.sha256` in quotes is data. The verified usage is empty. Any
   SHA-256 usage claim for that file is an extra.
4. **Check the denominator.** Exact files cover every scenario. Pairs cover
   direct calls combined with aliases, wrappers, misleading comments and
   removed calls. A scanner can pass every pair and still fail all string
   and unused-import files.

To explore an existing submission for either suite, use a fresh HTML path.
For example, after [running the first suite](#run-the-first-suite), run

```sh
python3 -m cbom_bench report runs/demo runs/claims.json --label Keywords -o runs/keywords.html
```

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

### Python adapter SDK

Use `cbom_bench.adapters.scan` with a callable that receives a temporary
source directory and returns a dictionary of completed rows by filename.
This minimal working example wraps the built-in baseline.

```python
from pathlib import Path
from cbom_bench.adapters import scan
from cbom_bench.baseline import keywords
from cbom_bench.score import score

def adapter(directory):
    results = keywords(directory)
    return {name: {"uses": row["uses"]} for name, row in results.items()}

root = Path("runs/demo")
claims = scan(root / "sources", adapter)
print(score(root, claims))
```

Replace the callback with a public scanner invocation and output conversion.
Raise on scan failure or incomplete coverage. Only emit an empty list for a
confirmed completed input. The SDK checks filenames and binds claims to the
input bytes. It cannot prove that an adapter actually ran a scanner. For the
roles suite, pass `suite="python-hash-roles-v1"` to `scan` and include both
`uses` and `mentions` in each callback row.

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
python3 -m cbom_bench report runs/roles runs/roles.json --label "Keyword baseline" -o runs/roles.html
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
includes cross-file calls, richer variants, and additional
scanner adapters. Keep unknowns outside the scored universe and document coverage.

## License

CBOM Bench is licensed under the [Apache License, Version 2.0](LICENSE).
