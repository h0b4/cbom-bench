# CBOM Bench

CBOM Bench helps you find where a cryptography bill of materials (CBOM)
scanner misses real calls or reports names that appear only in text.
Each mistake points to source with an independently verified answer. The
suites run from single Python files that call, import or only name a hash
algorithm, through small applications in Python, JavaScript and Java, to
Python repositories of up to 10,000 files with vendored dependencies.

The CLI and offline reports work independently. The [platform specification](PLATFORM.md)
defines the planned history of scans, benchmark releases and evaluations.

## Try it in one command

From this checkout with Python 3.11 or newer, run

```sh
python3 -m cbom_bench demo
```

The demo explains one false alarm and prints the path to a self-contained
HTML report. Open it locally in a browser with JavaScript enabled. Reports
follow the light or dark setting of the system. Select **Light** or **Dark**
in the top bar to change it. Switching themes or views keeps the selected
case.

- **Overview** opens with one sentence naming the run with the most exact
  files. A table of squares follows with one row per run and one column per
  scenario. Each square is one file. A filled square is an exact file. A red
  ring is a file with an extra or missing claim. Bars then show the extra,
  found and missed claims of each scored role beside precision and recall.
  A comparison adds the errors each run fixed and introduced. Select any
  count to open its files in Inspector. Print this view for a summary.
- **Inspector** lists the files. Search for an algorithm, filter errors and
  select a case to see its source, the verified claims and the claims of
  every run. Each claimed algorithm is one label, and a wrong one says
  whether it is extra or missing. Focus a case in the list and use the up
  and down arrow keys to step through results.

The demo creates a fresh directory under `runs/` every time.
No additional packages, scanner, model or web server are needed.

Both views use the same scores and reference run. The last line of a report
names the verifier and the scope of its results.

## Start with your question

| I want to… | Start here |
| --- | --- |
| See a scanner mistake without setting up a tool | [Try the demo](#try-it-in-one-command) |
| Test my scanner on calls, wrappers and misleading names | [Connect a scanner](#connect-a-scanner) |
| Run an installed scanner and keep a record of the attempt | [Run a scanner](#run-a-scanner) |
| Separate calls from imports and from names in text | [Run the semantics suite](#python-hash-semantics-v1) |
| Follow a call through an import into another file | [Run the cross-file suite](#python-hash-cross-file-v1) |
| Compare tools whose rules cover different libraries | [Run the libraries suite](#python-hash-libraries-v1) |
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

The v1 profile has exactly one valid catalog, so `--cbom` is a conformance
check. It cannot select other algorithms or change either suite.

The v1 generation profile reads the top-level `components` list. Supply one
`cryptographic-asset` with `cryptoProperties.assetType` set to `algorithm`
for each of SHA-256, SHA-384 and SHA-512. Names accept either `SHA-256` or
`sha256` style, case-insensitively. The generator restores the suite order.
Missing, duplicate, nested or unsupported components and family-only names
fail before generation. Optional `algorithmProperties` fields must match
the catalog.

This check covers the generation profile only. It does not validate arbitrary
BOMs or import findings. The catalog's fields were compared by hand with the
published CycloneDX 1.7 schema and registry on 2026-12-14. The tests do not
validate against that schema, because doing so needs a third-party validator. The catalog lists the algorithms to exercise. The
suite decides where to place calls, aliases, comments and decoys. The verifier
derives usage and mentions from source. See the
[platform compatibility policy](PLATFORM.md#cyclonedx-compatibility).

## Run a scanner

`run` executes one scanner adapter on a verified suite. The scanner gets a
temporary copy of the sources and nothing else. Results go to a fresh directory.

```sh
python3 -m cbom_bench generate runs/demo --seed 42
python3 -m cbom_bench run runs/demo --adapter cbom_bench.baseline -o runs/keywords
```

| File | Content |
| --- | --- |
| `attempt.json` | What ran on which bytes: the tool's name, version and settings, the adapter and its claim rule, the benchmark version and commit, a digest of the input inventory, timestamps, the machine (processor, core count, memory, GPUs and its load at the start, never its name), the outcome and a digest of every other file. |
| `raw/` | The scanner's own output, unmodified. |
| `claims.json` | Normalized, digest-bound claims. |
| `score.json` and `report.html` | The score and the offline explorer. |

A failed or incomplete scan still leaves `attempt.json` with the error. It
leaves no claims and no score. The input inventory covers the bytes the
adapter was given. The record lists the names of the `--set` options and not
their values, so a path or token passed that way stays out of it. Settings
that affect results belong in the adapter's `identity`. The record names no seed, case label or expected
answer, so it can travel with the raw output. Keep the other files private
during evaluation.

Add `--repeats N` for a scanner whose output can vary. Each repeat gets its
own directory and record. `stability.json` counts how often each error
appeared and lists the decisions that changed between repeats. A failed repeat
stays on disk and the command exits with an error after the planned repeats.

An adapter is an importable Python module. Pass tool locations and settings
with `--set KEY=VALUE`. Each module's docstring lists its options.

**An adapter is trusted code.** It runs inside the benchmark process with
your permissions, so it could read the suite's manifest or an earlier
repeat's output. `run` hands it only a copy of the sources, and the bundled
adapters pass only that copy to their tool. Review an adapter you did not
write before you rely on its score, and run an untrusted tool in its own
sandbox.

| Adapter | Tool |
| --- | --- |
| `cbom_bench.baseline` | Bundled keyword search |
| `scanners.keywords_code_only` | Keyword search over Python identifiers only |
| `scanners.hoba` | Hoba scan with its classifier server |
| `scanners.hoba_screen` | Hoba's keyword screen alone |
| `scanners.cbomkit` | CBOMkit action scanner |
| `scanners.cdxgen` | cdxgen `cbom` |
| `scanners.semgrep` | Semgrep with a local rule directory |
| `scanners.llm` | A language model through the `claude` or `codex` client |

For example, with a Hoba checkout beside this one and its classifier running
at `http://localhost:30000`, run

```sh
python3 -m cbom_bench run runs/demo --adapter scanners.hoba \
  --set executable=../hoba-sec/.venv/bin/hoba -o runs/hoba
```

Hoba can ask a hosted model in place of its local classifier. The endpoint
wants a key and Hoba sends none, so the adapter opens a forwarder on this
machine that adds it. Name the environment variable that holds the key,
never the key itself, and the price if the record should carry the cost:

```sh
TYPESAFE_API_KEY=... python3 -m cbom_bench run runs/demo --adapter scanners.hoba \
  --set executable=../hoba-sec/.venv/bin/hoba --set clef_url=https://api.typesafe.ai \
  --set model=jev-latest --set key_env=TYPESAFE_API_KEY --set price_per_mtok=0.042 -o runs/hoba-jev
```

The sources then leave this machine for that endpoint.

The modules under `scanners/` live outside the benchmark package. None is
needed for the baseline and none is imported by verification or scoring. Run
them from this checkout. Rule packs and tools with restrictive licences stay
outside the repository and are passed as options.

**Read what an adapter counts.** Each module states in `CLAIMS` which tool
output becomes a claim, and `run` copies that sentence into the attempt
record. An inventory scanner lists an algorithm for a file without saying
whether the code calls it. Its adapter here counts the listing as a usage
claim. Read such a score as how often a listing coincides with a call. The
[semantics suite](#python-hash-semantics-v1) shows which kinds of text the
tool lists. A tool with no rule for a construct completes with zero claims.
That is a valid result with undefined precision, and the attempt record
shows the scan completed.

**Bring your own tool.** Write a module with `NAME`, `CLAIMS`,
`identity(**options)` and `adapter(output, **options)`. `identity` returns the
tool's name, version and every setting that affects results. `adapter`
returns a callable that scans a directory, keeps raw output under `output` and
returns completed rows as described under
[Python adapter SDK](#python-adapter-sdk). Accept a `vocabulary` option to
receive the suite's algorithm identifiers.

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
python3 -m scanners.keywords_code_only runs/demo/sources > runs/revised.json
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
after the revision example and the optional [Hoba run](#run-a-scanner),
include Hoba on the same seed 42 inputs.

```sh
python3 -m cbom_bench compare runs/demo \
  --run "Keywords original=runs/claims.json" \
  --run "Keywords revised=runs/revised.json" \
  --run "Hoba=runs/hoba/claims.json" \
  --reference "Keywords revised" \
  --purpose "Which runs distinguish calls from comments, strings and unused imports?" \
  -o runs/changes.html
```

Each run is scored against the independently verified source. An incomplete
submission or a mismatched file digest stops the comparison. Record exact
versions and settings with your submissions. Labels and `--purpose` provide
context for readers and have no effect on scores.

On a suite with several roles, every run must claim the same roles. A run
that makes no claim for a role has no errors there, so subtracting it from a
run that does would report fixes nobody made. The command stops and names
the difference.

The **reference run** defaults to the first named input. Switch it in the
change panel of Overview or beside the case list in Inspector. Read each row
relative to that reference.

- **New** counts errors in the row that the reference avoided.
- **Fixed** counts reference errors the row avoided.
- **Persistent** counts errors both made.

Each error concerns one algorithm and role in one file. Select a change
count to inspect the affected files. A file can have several errors.
In Inspector, **Runs disagree** finds files with differing claims.
**Every run has errors** finds shared trouble spots even when all runs agree.

Omit `-o` and `--purpose` for JSON. The output includes the suite, seed,
reference and ordered runs. Each run contains its label, metrics and changes
(`fixed`, `new`, `unchanged`). The reports call `unchanged` errors
**Persistent**. The reference has `changes: null`.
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

The verifier also matches every file against the exact text of its scenario
and its seed-derived identifier. A wrapper replaced by a direct call, or a
mixed case that lost its comment, fails even when the usage answer and the
digest were updated to match. A removed-call control names no algorithm, so
its group is a pairing label.

This checks source semantics and the local digest implementation. It provides
no proof about arbitrary Python or estimate of production accuracy. A runtime
trace is a [separate optional step](#audit-a-run). Source hashes detect drift against a trusted manifest.
For independent reproduction regenerate from a pinned revision and seed.

### Public seeds and sealed runs

The generator is public and deterministic. Anyone who knows the seed can
rebuild the manifest, and a small seed can be recovered from the filenames
alone. Keeping `manifest.json` away from an honest scanner prevents
accidents. It does not stop a tool built to recognise the benchmark.

For an evaluation, generate with `--sealed` in place of `--seed`. This draws
a 128-bit seed, stores it in the private manifest and prints no seed. Publish
the manifest afterwards so others can replay the run. A sealed seed hides
filenames and identifiers. The program shapes stay public, so treat a score on
these suites as an upper bound for unseen code.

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
`uses` and `mentions` in each callback row. For a later suite, return any of
its roles, the same ones for every file. `scan` records them in the
submission and the scorer leaves the others unscored.

### Metrics

One decision per file and algorithm gives 72 decisions. Precision is TP / (TP + FP)
and recall is TP / (TP + FN). Undefined ratios appear as JSON null. An exact file
has every expected claim and no extras. Each paired check requires both the direct
case and its transformed case to be exactly correct. An always-silent scanner
therefore earns no credit for preserving behavior. The report lists individual
disagreements for diagnosis. The three removed-call controls are identical
bytes, so one false claim on a bare `import hashlib` counts three times.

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

## Python hash semantics v1

Does the scanner separate a call from an import and from a name in text?
This suite scores three roles for every file and algorithm.

| Role | A file has it when |
| --- | --- |
| `uses` | module-level code calls the algorithm |
| `imports` | a `from hashlib import` statement binds the algorithm, called or not |
| `mentions` | a comment or a string literal names the algorithm |

```sh
python3 -m cbom_bench generate runs/semantics --suite python-hash-semantics-v1 --seed 42
python3 -m cbom_bench verify runs/semantics
python3 -m cbom_bench run runs/semantics --adapter cbom_bench.baseline -o runs/semantics-keywords
```

Ten forms for each of three algorithms give 30 files and 90 decisions per
role. Seven paired checks per algorithm start from one file and change one
thing. They remove the call and keep the import, add an unused import, add a
string or a comment naming another algorithm, add a string naming the called
algorithm, turn a string into a comment, or add every role at once. The seed
chooses filenames, one identifier per algorithm and which other algorithm
each added role names. One algorithm can have several roles in a file.

A submission names the suite and may list the roles it claims.

```json
{
  "suite": "python-hash-semantics-v1",
  "roles": ["uses"],
  "files": {
    "example.py": {
      "sha256": "replace with the digest of the file bytes",
      "uses": ["sha256"]
    }
  }
}
```

Omit `roles` to claim all three. Every row carries exactly the claimed
roles. The score reports each claimed role under `roles` with its own counts,
exact files and pairs, and lists the rest under `unscored_roles`. An unclaimed
role is never scored as zero. The top-level `exact_files`, `role_accuracy`
and `pairs_correct` are null unless every role is claimed, because a total
over fewer roles would put a different denominator under the same name.

A role's own pair count covers the pairs in which some file has that role.
Turning a string into a comment involves no call, so it is not a usage pair
and a silent scanner earns nothing for it.

The keyword baseline claims usage only. Expect usage precision 0.467, recall
1.0, nine of 30 files exact for usage and three of 18 usage pairs.

## Python hash cross-file v1

Does the scanner follow an import to the file that makes the call? Run this
experiment separately from the other suites.

```sh
python3 -m cbom_bench generate runs/crossfile --suite python-hash-crossfile-v1 --seed 42
python3 -m cbom_bench verify runs/crossfile
python3 -m cbom_bench run runs/crossfile --adapter cbom_bench.baseline -o runs/crossfile-keywords
```

Each case is a project directory with a caller `app.py` and one or two
provider modules. A provider defines one function that calls a `hashlib`
constructor. The caller imports that function and calls it. Every file is
scored for two roles. `uses` means that running the file on its own, with its
sibling modules importable, invokes the algorithm. `provides` means the file
defines a function whose body calls the constructor. The call counts for the
caller. A provider that is never called at module level uses nothing.

Three groups each hold six projects, for 42 files and 252 decisions. Three
projects import the function directly, through its module and under an alias.
One keeps the import and removes the call. Two place a second provider beside
the first with the same function name and a different algorithm. The caller
imports from one module, then from the other, and its usage must follow the
import path. The seed changes directory, module, function and alias names. It
also chooses which of the other two algorithms the second provider calls.

The verifier resolves each import to a sibling file, requires that file to
define the imported function and checks the exact text of every file. Twelve
pairs each list every file of both projects. Whether a provider is reachable
from some other entry point is not scored.

The keyword baseline claims usage in all 24 providers and in no caller.
Expect usage precision 0.0, recall 0.0, three exact files and zero passing
pairs. These scores describe only these controlled examples.

## Python hash libraries v1

Can a scanner recognise the same hash through two Python libraries?
Run this experiment separately from the default suite.

```sh
python3 -m cbom_bench generate runs/libraries --suite python-hash-libraries-v1 --seed 42
python3 -m cbom_bench verify runs/libraries
python3 -m cbom_bench run runs/libraries --adapter cbom_bench.baseline -o runs/libraries-keywords
```

Each of five groups uses one algorithm from MD5, SHA-1, SHA-256, SHA-384
and SHA-512. Three files compute the digest of the bytes `abc`. One calls
the named `hashlib` constructor, one passes the name to `hashlib.new`
and one uses the PyCA `cryptography` package. Two controls retain the
imports and comment out the calls.

The 25 files give 125 usage decisions and 20 paired checks. Changing the
library or passing the name as a string preserves usage. Commenting out
a call clears it. Each pair requires both files exactly right.

The verifier checks the syntax tree, comment tokens and known digests.
It needs only the standard library. The seed changes only filenames.

The keyword baseline recognises the three SHA-2 names everywhere,
including comments. Expect precision 0.6, recall 0.6, 13 exact files
and six passing pairs.

## Application suites

Can a scanner tell what a small application really runs from what it only
mentions? Three suites ask this of whole projects, not single files.

| Suite | Projects per seed | Libraries | Verifier needs |
| --- | --- | --- | --- |
| `python-apps-v1` | 2,400 | hashlib, hmac, PyCA cryptography, PyCryptodome | standard library only |
| `javascript-apps-v1` | 1,200 | Node `crypto` | Node 18 or later, `CBOM_BENCH_NODE` |
| `java-apps-v1` | 1,500 | JCA `getInstance` | a JDK 17 or later, `CBOM_BENCH_JDK` |

```sh
python3 -m cbom_bench generate runs/apps --suite python-apps-v1 --seed 42
python3 -m cbom_bench verify runs/apps
python3 -m cbom_bench run runs/apps --adapter cbom_bench.baseline -o runs/apps-keywords
```

A case is a project directory of two to nine files with a fixed entry point.
A scanner still reports per file, and the benchmark folds a project's files
into one answer. Each project is scored on two roles over 26 algorithms, from
hashes and HMAC to ciphers, block modes, signatures and key derivation.

- `present` live code names the algorithm to a cryptographic library, run or not
- `uses` the entry point actually invokes it

Projects put the call in another file, three files deep, behind a class or a
closure. They pass the algorithm's name through arguments, configuration and
lookup tables, or build it at run time. They hold calls that never run,
comments, strings, identifiers and their own look-alike functions that carry
an algorithm's name and do no cryptography. Each case lists these properties
as `traits`, and a score reports recall and false claims for every one.

Projects come as twins that differ by one small edit. The edit keeps the
answers, changes the algorithm, removes the call from the run or touches only
dead code. A pair counts when both twins are exactly right.

`report` and `compare` draw these suites with the same two views. Overview
counts exact projects and groups them by trait, so a project stands under
each trait it holds. Inspector shows every file of the selected project
under its own name.

What nobody can verify stays out of the score under `unknown`: the HMAC inside
PBKDF2, an import that nothing uses, and a name in a lookup table that this
run does not select. `cbom_bench/apps.py` holds the full contract that all
three verifiers apply.

The Python verifier interprets each project in a closed evaluator with a
model of the four libraries, and rejects whatever it cannot decide. The
JavaScript and Java verifiers check a closed dialect and then run every
project once with the cryptographic API instrumented. An answer holds inside
that dialect, API table and entry point.

On seed 42 the keyword baseline claims `present` only. Expect precision 0.66
and recall 0.96 on Python, 0.70 and 0.94 on JavaScript, 0.66 and 0.85 on
Java, and under one project in three exactly right on each.

## Hard Python applications

Can a scanner work out what a program computes, not just read what it names?

```sh
python3 -m cbom_bench generate runs/hard --suite python-apps-hard-v1 --seed 42
python3 -m cbom_bench verify runs/hard
python3 -m cbom_bench run runs/hard --adapter cbom_bench.baseline -o runs/hard-keywords
```

`python-apps-hard-v1` holds 1,000 projects under the same contract as the
application suites. In each one a small computation decides the answer. A
rolling checksum over a label indexes a table of hash names. A name is
stored reversed, shifted, in hex or in base64 and decoded at run time. A
guard holds only after arithmetic on lengths and constants. A loop runs zero
times, a handler is replaced before use, a subclass overrides the method that
names the algorithm, a constructor is picked from a table by a computed index.

Twins differ in one literal on one line, at most twelve characters, and that
is enough to change which algorithm runs. The verifier is the closed
interpreter of `python-apps-v1` and needs only the standard library. The
tests also run projects with the real `hashlib` and `hmac` instrumented and
require the same algorithms.

On seed 42 the keyword baseline scores precision 0.56 and recall 0.90 on
`present`, with no project and no twin pair exactly right.

## Repositories with dependencies

Does a scanner's answer survive when the same code sits in a repository a
thousand times larger, or five dependencies away from the entry point?

```sh
python3 -m cbom_bench generate runs/repo --suite python-repo-v1 --seed 42
python3 -m cbom_bench verify runs/repo
python3 -m cbom_bench run runs/repo --adapter cbom_bench.baseline -o runs/repo-keywords
```

`python-repo-v1` holds 190 repositories with 92,800 Python files per seed.
A repository has an entry point `main.py`, a first-party package `app/`, a
lock file `deps.py`, and dependencies vendored under
`third_party/<name>-<version>/`. A case is one component: the first-party
code or one dependency directory. Each of the 3,790 components is scored on
`present` and `uses` under the contract of the application suites, and an
algorithm belongs to the component whose file holds the call into the
library, wherever its name came from.

| Files in a repository | 10 | 100 | 1,000 | 10,000 |
| --- | --- | --- | --- | --- |
| Repositories per seed | 80 | 80 | 24 | 6 |

The same cryptographic code is placed at every size. A repository of 100
files holds the components of its ten-file version with the same answers,
and everything added holds no cryptography, though it does hold comments,
strings and identifiers that spell algorithm names. A change in a scanner's
answers from one size to the next is therefore the effect of scale alone,
and a score reports every count per size. Add `--limit 160` to `generate`
for the first 160 repositories, which are the two smaller sizes.

The executed call sits zero to five dependencies below the entry point, and
the trait `depth-N` says how many. Its algorithm may be spelled where the
call is, in another file, or only in another component that passes the name
down. A component can also hold cryptography that never runs: in a release
the lock does not select, in a locked dependency nothing imports, in a
function nobody calls. Twins differ in one line, such as the lock choosing
the other release of a dependency.

A scanner is started once for every repository, on a tree that holds that
repository alone, so `attempt.json` records the seconds of each one under
`projects`, with the tokens and cost where the tool reports them. One
repository that fails fails the run.

The verifier is the closed interpreter of `python-apps-v1` with one import
root per locked dependency. It derives every answer, every trait and the
size ladder from the bytes. The tests also run sampled repositories under
real Python with `hashlib` and `hmac` instrumented and require the same
algorithms in the same components.

On seed 42 the keyword baseline keeps a recall near 0.95 on `present` at
every size while its precision falls from 0.67 at 10 files to 0.39 at 100,
0.07 at 1,000 and 0.01 at 10,000, where a repository gets 565 false claims.
No repository and no twin pair is entirely right at any size.

`scanners.llm` asks a model about one repository per request and reads one
answer per component. `"read": "slice"` sends only the files that a parser
picks: those that name an algorithm or a cryptographic library, the import
path from the entry point to each, and what the files on that path import.
That is about a quarter of a 100-file repository and a tenth of a
10,000-file one, and what is left out the model never sees. `window` is
the most characters of source one request may carry, 600,000 unless set. A
repository beyond it fails the run and is never cut short.

## Compare many scanners with repeats

A campaign runs every scanner on every suite several times and survives any
interruption. Write a plan, then init, run and report.

```json
{
  "repeats": 20,
  "suites": [{"id": "python-apps-v1", "seed": 42}],
  "scanners": [
    {"name": "keywords", "label": "Keyword baseline", "adapter": "cbom_bench.baseline"},
    {"name": "claude-haiku", "label": "Claude Haiku", "adapter": "scanners.llm", "parallel": 2,
     "options": {"backend": "claude", "model": "haiku"}}
  ]
}
```

```sh
python3 -m cbom_bench campaign init runs/campaign --plan plan.json
python3 -m cbom_bench campaign run runs/campaign --jobs 8
python3 -m cbom_bench campaign status runs/campaign
python3 -m cbom_bench campaign report runs/campaign
```

`init` generates and verifies each suite once and freezes it by digest.
`run` does one attempt per suite, scanner and repeat, breadth first, and
skips every attempt that already completed. Run it again after a crash, a
usage limit or a reboot and it continues. A failed attempt is kept beside
the others and tried again. `init` with a longer plan adds suites, scanners
or repeats to the same campaign. `report` writes `comparison.html` and
`summary.json` from whatever has completed. The page looks like the offline
explorer and follows the light or dark setting of the system. It opens with
the scanner that answers the most applications exactly, among those that ran
every suite, then one bar per scanner over all suites. A table gives what a
run takes: wall-clock time, tokens and the cost the model client reports,
per 1,000 applications, and how many answers changed between repeats. Each
suite then has one table per role with exact applications, twin pairs and
the share found or wrongly claimed for every trait. The last line names the
machines the runs used. Precision, recall and F1 of every run are in
`summary.json`.

Repeats of one frozen suite show how much a scanner's own answers vary on
the same input. They say nothing about another draw of applications. For
that, make a second campaign from the same plan with other seeds and put
the campaigns on one page. A suite entry also takes `"limit": 200` to
freeze only its first 200 applications, in whole twin pairs.

```sh
python3 -m cbom_bench campaign init runs/seed-43 --plan plan-43.json
python3 -m cbom_bench campaign run runs/seed-43
python3 -m cbom_bench campaign report runs/campaign --also runs/seed-43
```

Each figure on the combined page is the mean over seeds of each seed's
mean, with the lowest and highest single run. An answer counts as changed
only between repeats of one seed.

`campaign frontier` answers which scanner is the cheapest that is not
measurably worse than the best.

```sh
python3 -m cbom_bench campaign frontier runs/models --also runs/tools
```

It compares scanners on the repositories that all of them completed, at the
same seed, and counts a repository as right when every one of its cases is.
For each scanner it prints the repositories only the best got right, those
only this scanner got right, and the chance of a split that uneven between
two equally good scanners, by the exact sign test. A scanner is level with
the best at a chance of 0.05 or more. On few repositories that is weak
evidence, which is why both counts are printed. The pick is the level
scanner with the lowest reported cost per repository. A scanner that
reports no cost is never treated as free.

`scanners.llm` asks a language model through the `claude` or `codex` client.
Every request is a new process in an empty directory, with no session, no
memory and no tools. The model gets the role definitions, the ids in scope
and the sources. Every answer is cached under the campaign by model, prompt
and repeat, so a stopped run repeats no request and each repeat is a fresh
sample. Two options decide how much the model sees:

- `batch` is the number of projects in one request, 8 unless set. A model
  that reads generated projects side by side can learn the generator's
  habits from the neighbours, which a scanner that sees one project at a
  time cannot. Set `batch` to 1 for a fair comparison. Larger batches only
  save tokens.
- `prompt` is `briefed` unless set: the model is told which constructs
  count and which do not, such as dead code and names in comments. `plain`
  gives one sentence per role. No other scanner is told the rules, so the
  two prompts show how much of a model's score is the briefing.

Model runs cost tokens: 6,100 projects take 6,100 requests per repeat at
`batch` 1.

`"backend": "http"` posts each request to any server that speaks the
OpenAI chat-completions protocol, such as a local model server or a small
hosted model. `url` is the base URL, to which the adapter adds
`/chat/completions`, and `model` is required. `key_env` names the
environment variable that holds the key; the key itself is never written,
and without `key_env` no key is sent. `price_in` and `price_out`, in US
dollars per million input and output tokens, give each request a cost from
the token counts the server reports; without them the run has no cost, not
a cost of zero. `max_tokens`, `temperature` and `json`, which asks for a
JSON object, are sent only when set. A busy server, a server error or a
timeout is tried again up to five times, and then the scan fails. The
backend offers no tools and refuses an answer that calls one. The endpoint,
model and every setting that can change an answer are part of the cache
key and the scanner's identity. When the URL is not on this machine, the
sources leave it.

```json
{"name": "qwen-local", "label": "Qwen 7B, local", "adapter": "scanners.llm", "parallel": 2,
 "options": {"backend": "http", "url": "http://127.0.0.1:8000/v1", "model": "qwen2.5-7b-instruct",
             "prompt": "compact", "batch": 1, "temperature": 0, "price_in": 0, "price_out": 0}}
```

`"prompt": "compact"` gives the rules of `briefed` in 1,260 characters
instead of 2,000, counted with the Python suite's ids, and asks for minified JSON with two disjoint lists per project,
`used` and `unused`, and nothing else. `present` is read as both lists and
`uses` as the first, so the answer holds each id once and the model has no
room for explanations. An answer in another shape is unreadable and is
asked again. For a comparison of speed and cost, the adapter reports for
every backend the requests, input and output tokens, the cost where it is
known, the total model seconds and the median and 95th percentile of
seconds per request.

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
each static role has nine positives and 18 bounded negatives. Without a
workload all 27 runtime execution questions remain unknown. Those unknowns
contribute to neither precision nor recall. A malformed fixture aborts the
export. The original usage suite makes no comment classification claims.

Add `--execute` to also run the fixtures. After static verification has
accepted every byte, `verify SUITE --execute` runs each file once in an
isolated child interpreter from a temporary copy of the sources. The workload
is `run-module-as-main`. The module is executed once as the entry point with
its directory importable, and nothing else is called. The command records
which `hashlib` constructors were invoked and stops if they differ from the
statically verified usage. With `--evidence --execute` the `executed` role is
positive for an observed call and negative when the file ran to completion
without one. A negative holds for this workload only. A file that imports a
package outside the standard library stays unknown, whether or not the package
is installed. Nothing is executed without the flag or when verification fails.
The child interpreter is isolated from user settings. It is not a sandbox.
Safety rests on the verifier accepting only the exact text of each scenario.

## Extending the benchmark

Run `python3 -m unittest discover -v` to check the benchmark itself.
See the [product guide](PRODUCT.md) for user decisions and planned interfaces.

Add independent semantic checks and deliberately broken fixtures for each new
construct. Version the suite when its meaning or case mix changes. A new suite
is a package under `cbom_bench/suites/` with separate `generate` and `verify`
modules and one line in the registry. Its verifier derives the whole case
table from the bytes and never imports the generator. A suite whose
projects divide into scored parts gives a `split` function, names its
`GROUPS` to have every count reported per group, and sets `INVOCATION` to
`"project"` to have each project scanned and timed on its own. Keep unknowns
outside the scored universe and document coverage.

## License

CBOM Bench is licensed under the [Apache License, Version 2.0](LICENSE).
