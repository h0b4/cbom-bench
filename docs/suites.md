# Suites

What each suite holds, what it scores and how its answers are established. A suite ID carries its
own version and changes only when the suite's meaning or case mix changes. The [guide](guide.md)
has the commands that every suite shares.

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
trace is a [separate optional step](guide.md#audit-a-run). Source hashes detect drift against a trusted manifest.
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
hashes and HMAC to ciphers, block modes, signatures and key derivation. The
Java suite scores 23 of them: a stock JDK runs no BLAKE2b, scrypt or HKDF
by name.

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
code or one dependency directory. Each component, 3,790 of them at seed 42, is scored on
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
