# CBOM Bench roadmap and research agenda

CBOM Bench is an open, programmatically verifiable benchmark for cryptographic
software composition analysis. It measures how accurately tools discover
cryptographic assets and their relationships in software.

**Every scored assertion must be independently machine-verifiable.**

A cryptography bill of materials (CBOM) scanner such as hoba-sec discovers
cryptography. This project measures that discovery. Develop the benchmark first
and let reproducible results guide scanner improvements. A competing tool that
outperforms hoba should be able to demonstrate that on equal terms.

## Ground truth and fairness

- People and models may propose scenarios and write code. Neither human labels
  nor model judgments establish ground truth. Scanner agreement cannot establish it either.
- Separate construction from verification. A generator describes intended behavior.
  An independent verifier checks the actual artifact without relying on that intent.
- Distinguish verified positives, verified negatives and unknowns. State the
  exact property, scope and assumptions for each. A missing runtime observation
  cannot establish absence. Report unknowns and verification coverage separately.
  Reject broken fixtures and incomplete submissions before scoring.
- Use scanner-independent vocabulary, evidence rules and scoring. Integrate
  scanners through public outputs. Keep the benchmark independent of hoba's
  code, taxonomy, prompts and thresholds.
- Reproduce each run from a pinned suite revision, seed, environment and scanner
  configuration. Reserve fresh scenario structures for evaluation to discourage
  overfitting. Publish specifications, datasets and results so others can replay
  completed evaluations.
- State what a private manifest protects. The generator is public, so anyone
  who knows the seed can rebuild the answers, and a small seed can be recovered
  from filenames. A development run uses a public seed. An evaluation uses a
  [sealed seed](docs/suites.md#public-seeds-and-sealed-runs) and publishes the
  manifest afterwards. Fixed program shapes stay recognisable until suites
  vary structure. Until then a score on a public suite is an upper bound for
  unseen code.

## Questions to measure

| Suite | Question |
| --- | --- |
| Recognition | Which algorithms, protocols and primitives are present? |
| Semantics | Does code use an asset, declare it, mention it or include it as test data? |
| Variants | Which modes, key lengths, padding schemes, curves and parameters apply? |
| Indirection | Can a tool follow aliases, wrappers, abstractions and calls across files? |
| Implementation | Can it identify handwritten implementations without recognizable names? |
| Configuration | Which algorithms are selected, enabled or disabled? |
| Material | Which keys, certificates and other cryptographic artifacts are present? |
| Provenance | Which component provides each cryptographic capability? |
| Relationships | How are applications, algorithms, keys and providers connected? |
| Runtime | Which statically identified operations execute under a specified workload? |
| Robustness | Do results stay stable under equivalent transformations and change correctly when behavior changes? |

Initial scope covers code and reproducible local experiments. Live cloud
infrastructure, physical HSMs and general SBOM benchmarking are outside it.

## Milestones

Each milestone names how its answers are established. A milestone without a
workable oracle is not ready to start.

| Release | Goal | How answers are established | Status |
| --- | --- | --- | --- |
| v0.1 | Python generator, independent verification engine and positive and negative controls | A closed static evaluator resolves calls in the syntax tree. | Done |
| v0.2 | Metamorphic testing and semantic classification | The same evaluator, plus the exact text of every scenario. | Done with the roles and semantics suites |
| v0.3 | Cross-file resolution and behavioral verification | Static import resolution, plus one run of each verified file with the hash constructors instrumented. The two answers must agree. The application suites add a closed interpreter over whole projects: calls behind modules, never-invoked functions, names selected by arguments and configuration, structure that changes with the seed, and ciphers, modes, signatures and key derivation. | Hash suites and `python-apps-v1` available |
| v0.4 | Java, Go, JavaScript, C and C++ suites | One closed evaluator per language. A verifier may need that language's parser or toolchain. The core package and the Python suites stay free of dependencies. A suite whose verifier cannot run is unverified and unscored. | `java-apps-v1` and `javascript-apps-v1` available, each verified by a closed dialect check and one instrumented run. Go, C and C++ planned |
| v0.5 | Scale and provenance: repositories with dependencies, then controlled transformations in real-world repositories | Generated repositories: the closed interpreter with one import root per locked dependency, answers per component. Real repositories: score only the planted change, checked by a rule on the patch itself. Everything else in the repository stays unknown. | `python-repo-v1` available: generated repositories of 10 to 10,000 files. Real-world repositories planned |
| v1.0 | Stable benchmark specification and reproducible public leaderboard | Frozen suites with sealed seeds. A published result is one the evaluator ran or reproduced. | Planned |

The package version follows these milestones and is behind them: version 0.2
holds everything the table marks as available. A suite ID carries its own
version and changes only when that suite's meaning or case mix changes.

## Project structure and user journey

The [product guide](PRODUCT.md) maps each interface to a user decision.
The [platform specification](PLATFORM.md) defines how experiments span
scanner and benchmark releases. The standalone CLI remains the runnable
contract for generation, verification, scanning and scoring.

The CLI in `cbom_bench/__main__.py` coordinates four steps. Each step has
a boundary that a new suite must preserve.

1. **Generate.** A benchmark author chooses a versioned suite and seed.
   `generate.py` writes public sources and a separate private manifest.
   Suites added after v1 are packages under `suites/` with their own
   generator and verifier modules.
2. **Verify.** `verify.py` derives claims and scenarios from the artifacts
   independently. Reject incomplete matrices, unsupported fixtures, incorrect
   labels and files that do not match their scenario. `evidence.py` exports
   private assertions with their source digests, verification methods and
   coverage. Runtime execution stays unknown unless a workload ran.
3. **Scan.** `run` executes an adapter module on the sources alone, converts
   the tool's public output to digest-bound claims and writes a record of
   the attempt. Adapters live in `scanners/`, outside the benchmark package.
   The keyword baseline in `baseline.py` exercises this interface. Stop on
   skipped or failed inputs.
4. **Score and reproduce.** `score.py` verifies again, validates every row
   and reports errors by file and transformation. An evaluator can inspect
   a failing pair, change the scanner and replay the same inputs. The attempt
   record holds the benchmark revision, input digest, environment and tool
   settings. The seed stays in the private manifest.

## Platform delivery

The research milestones above come first. They decide what the benchmark can
verify, and a history of results is only as useful as the cases behind it.
The priorities below order work inside the platform. Adding a catalog leaves
the existing suite definitions, submission formats and offline comparison
commands intact.

One piece of the platform is already in the CLI. `run` writes the
[portable attempt record](docs/guide.md#run-a-scanner) that the catalog will
import. Start the catalog once two benchmark releases and two builds of one
scanner exist to compare. Until then the remaining rows wait.

| Priority | Deliverable | Proof it works |
| --- | --- | --- |
| P0 | Register immutable benchmark releases, scanner builds, settings, input snapshots and private verified truth. | Keep distinct cases with identical bytes. Import historical artifacts without guessing missing provenance. |
| P0 | Pin the [CycloneDX asset vocabulary and normalization rules](PLATFORM.md#cyclonedx-compatibility). The [v1 generation profile](docs/guide.md#generate-with-cyclonedx) is available in the CLI. | Replay both suites byte-for-byte with reordered assets and aliases. Reject conflicting variants without changing the score contract. |
| P0 | Record experiments, attempts, submissions and evaluations in an indexed catalog. Store artifacts separately. | Resume interrupted imports, distinguish retries from repeats and reproduce a saved score after a grading correction. |
| P0 | Check comparison eligibility, explain missing evidence and plan replays. | Block a release claim when both inputs and build changed. Fill one missing cell and match the CLI on the common inputs. |
| P1 | Deliver Overview, Scanners, Benchmarks, Experiments and Inspector. | Follow a release change from history to a verified decision and export the selected results. |
| P1 | Import scanner CBOMs, export verified inventories and benchmark CycloneDX compliance. | Distinguish format errors from discovery errors. Reject unsupported file-level scoring and preserve unknowns. |
| P1 | Support explicitly mapped subsets, repeated trials and multi-build comparisons. | Show one shared denominator, exclusions, variability and complete pairs. Validate the history workflow with 300,000 mixed attempts. |
| P2 | Add CI integration and public datasets and leaderboards. | Distinguish invalid runs from quality failures and publish only reproducible, comparable results. |

Start with the [release decision](PLATFORM.md#a-release-decision) using
local artifacts. The [acceptance checks](PLATFORM.md#delivery-and-acceptance)
define what to validate before expanding the deployment.

## Growing the benchmark

Keep the benchmark useful to any scanner author. Prioritize testable questions
about code over the current weaknesses of any one tool.

- **Suite authors** define the semantic scenarios, transformations and allowed
  vocabulary before rendering sources. A new construct needs a verifier that
  rejects both incorrect expectations and deliberately altered programs.
- **Scanner authors** implement adapters against public scanner output. Keep
  scanner-specific mappings and dependencies out of verification and scoring.
- **Evaluators** freeze a suite revision and reserve unseen program structures
  for evaluation. Publish the specification, inputs, evidence, scanner settings
  and reports after evaluation so third parties can reproduce each score.

As the suite grows, split specifications and transformations from language
generators, keep verifiers independent, and add adapters, pinned corpus
manifests and report exporters when their first consumers exist. Track
verification coverage, detection quality and transformation results separately.
A runtime observation can establish execution for a particular workload.
Missing observations leave execution unknown.

## Acceptance criteria

The [runnable suites](docs/suites.md) cover these checks in `tests/`.

**v0.2**

- Preserve the default 24-file suite, its 72 decisions and its JSON contract.
- Cover all six directed SHA-2 substitutions with the comment held fixed.
  A complete correct submission passes six pairs. The keyword baseline passes zero.
- Reject stale usage, incorrect mentions and changes to a pair even when the
  source digest and labels have been updated together.
- Report usage and mention errors separately. Require both endpoints and
  both roles for pair credit.

- Reject a usage case whose text is not its scenario, even when the usage
  answer and digest were updated to match.
- Score calls, imports and mentions as separate roles in the semantics suite.
  Leave a role the scanner does not claim unscored.

**v0.3**

- Resolve a caller's import to a sibling provider file and require that file
  to define the imported function. Reject an import that resolves nowhere.
- Score `uses` for the file that makes the call and `provides` for the file
  that defines it. Keep a provider's reachability from other entry points
  outside the score.
- Hold two providers with the same function name fixed and change only the
  import path. The used algorithm must follow the path. The keyword baseline
  passes zero of 12 pairs.
- Run every verified file once with `verify --execute` and require the
  observed calls to equal the static usage answer in every suite. A file that
  cannot run stays unknown.

**Application suites**

- Derive `present`, `uses`, `unknown` and every trait of a project from its
  bytes in a closed interpreter, and reject a project the interpreter cannot
  decide. Reject a manifest whose answers, traits or digests were edited.
- Keep twins one small edit apart and name the pair by what the edit did to
  the answers. Give pair credit only when both twins are exactly right.
- Run sampled projects with the real libraries instrumented and require the
  algorithms the interpreter derived.
- Leave a role a scanner does not claim unscored. A failed scan has no claims
  and no score, and its record and raw output are kept.

**Campaigns**

- Freeze each suite once by digest and check the bytes before every use.
- Count an attempt only when its record says completed and its claims and
  score match the recorded digests. Continue after any interruption without
  repeating a completed attempt.
- Keep seeds apart: an answer counts as changed only between repeats of one
  seed, and a figure over seeds is the mean of each seed's mean.

**Repositories with dependencies**

- Place every event and literal site in the component whose file holds the
  expression, and score each component as its own case.
- Hold the cryptographic code fixed across sizes: a component of a smaller
  repository has the same answers and traits in every larger one, and what a
  larger one adds holds nothing. Reject a suite where this fails.
- Reject an answer moved to a neighbouring component, a lock edited to select
  another release, and a twin that differs in more than one line of one file.
- Start a scanner once per repository on a tree that holds nothing else, and
  record the time of each. Report every count per repository size, and recall
  per dependency depth.
- Run sampled repositories under real Python and require the same algorithms
  in the same components.

## Next

The application suites no longer separate the strongest scanners. On seed 42
the large hosted models answer 99.9 to 100 percent of small applications
exactly, so further work on those suites measures little. What still
separates scanners is scale, depth and cost.

1. Measure every scanner by repository size and dependency depth on
   `python-repo-v1`, over several seeds, with time and cost per repository.
2. Find the cheapest scanner that is not measurably worse than the best: small
   and local models through the `http` backend, the compact prompt and the
   static slice, each compared on the same repositories with
   `campaign frontier`. A first run per seed has a small hosted model on the
   static slice level with the large ones at every size. Repeat it over seeds,
   and try models that run on this machine.
3. Let a model answer for a repository whose slice is too large to send. A
   request per component can settle `present`. `uses` needs a summary of each
   component that a second request can follow across components. Until that
   exists, a repository beyond the window is a failed run, never a truncated
   one.
4. Give the largest size more positives per seed, and vary the code that does
   no cryptography so that it cannot be recognised by its shape.
5. Then real-world repositories with one planted change, and Go, C and C++.
