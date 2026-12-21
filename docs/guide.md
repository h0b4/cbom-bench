# Guide

How to run CBOM Bench: the demo and its report, a first suite, a scanner of your own, and a
comparison of runs. [Suites](suites.md) describes what each suite holds and how its answers are
verified. [Comparing scanners](campaigns.md) covers campaigns, model scanners and the results site.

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
| Test my scanner on calls, wrappers and misleading names | [Connect a scanner](suites.md#connect-a-scanner) |
| Run an installed scanner and keep a record of the attempt | [Run a scanner](#run-a-scanner) |
| Separate calls from imports and from names in text | [Run the semantics suite](suites.md#python-hash-semantics-v1) |
| Follow a call through an import into another file | [Run the cross-file suite](suites.md#python-hash-cross-file-v1) |
| Compare tools whose rules cover different libraries | [Run the libraries suite](suites.md#python-hash-libraries-v1) |
| Check a CycloneDX asset catalog against the Python suites | [Generate with CycloneDX](#generate-with-cyclonedx) |
| Check whether a scanner notices a changed call under an unchanged comment | [Run the roles suite](suites.md#python-hash-roles-v1) |
| Understand why a finding was marked wrong | [Inspect the evidence](#audit-a-run) |
| Compare scanners, releases or settings | [Compare runs](#compare-runs) |
| Understand which historical results can be compared | [Platform comparison rules](../PLATFORM.md#comparison-contract) |
| Design a new challenge | [Read the research agenda](../ROADMAP.md) |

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
[platform compatibility policy](../PLATFORM.md#cyclonedx-compatibility).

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
whether the code calls it. On a suite of single files its adapter here
counts the listing as a usage claim. Read such a score as how often a
listing coincides with a call. On a suite of projects the adapter counts it
as `present` and makes no claim about what runs. The
[semantics suite](suites.md#python-hash-semantics-v1) shows which kinds of text the
tool lists. A tool with no rule for a construct completes with zero claims.
That is a valid result with undefined precision, and the attempt record
shows the scan completed.

**Bring your own tool.** Write a module with `NAME`, `CLAIMS`,
`identity(**options)` and `adapter(output, **options)`. `identity` returns the
tool's name, version and every setting that affects results. `adapter`
returns a callable that scans a directory, keeps raw output under `output` and
returns completed rows as described under
[Python adapter SDK](suites.md#python-adapter-sdk). Accept a `vocabulary` option to
receive the suite's algorithm identifiers.

## Compare runs

A **run** is a named submission from one scanner with one version and set
of settings. Give each run a unique name and use the same verified suite
for all of them. A previous release, a different scanner and an experimental
configuration can all appear in one report.

This command takes a single verified suite. If the benchmark changed too,
use the [release decision guide](../PLATFORM.md#a-release-decision) to choose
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

## Audit a run

After verification, an evaluator can export private evidence for either suite.
Keep this file and the manifest outside the scanner input. The example uses
the suite that the [roles workflow](suites.md#python-hash-roles-v1) generates.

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
See the [product guide](../PRODUCT.md) for user decisions and planned interfaces.

Add independent semantic checks and deliberately broken fixtures for each new
construct. Version the suite when its meaning or case mix changes. A new suite
is a package under `cbom_bench/suites/` with separate `generate` and `verify`
modules and one line in the registry. Its verifier derives the whole case
table from the bytes and never imports the generator. A suite whose
projects divide into scored parts gives a `split` function, names its
`GROUPS` to have every count reported per group, and sets `INVOCATION` to
`"project"` to have each project scanned and timed on its own. Keep unknowns
outside the scored universe and document coverage.
