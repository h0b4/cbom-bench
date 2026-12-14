# CBOM Bench research agenda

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

| Release | Goal |
| --- | --- |
| v0.1 | Python generator, independent verification engine and positive and negative controls |
| v0.2 | Metamorphic testing and semantic classification |
| v0.3 | Cross-file resolution and behavioral verification |
| v0.4 | Java, Go, JavaScript, C and C++ suites |
| v0.5 | Controlled transformations in real-world repositories |
| v1.0 | Stable benchmark specification and reproducible public leaderboard |

## Project structure and user journey

The [product guide](PRODUCT.md) maps each interface to a user decision.
The [platform specification](PLATFORM.md) defines how experiments span
scanner and benchmark releases. The standalone CLI remains the runnable
contract for generation, verification, scanning and scoring.

The CLI in `cbom_bench/__main__.py` coordinates four steps. Each step has
a boundary that a new suite must preserve.

1. **Generate.** A benchmark author chooses a versioned suite and seed.
   `generate.py` writes public sources and a separate private manifest.
2. **Verify.** `verify.py` derives claims from the artifacts independently.
   Reject incomplete matrices, unsupported fixtures and incorrect labels.
   `evidence.py` exports private assertions with their source digests,
   verification methods and coverage. Runtime execution remains unknown.
3. **Scan.** A scanner author runs a tool on the sources alone and converts
   its public output to digest-bound claims. The keyword baseline in
   `baseline.py` exercises this interface. Stop on skipped or failed inputs.
4. **Score and reproduce.** `score.py` verifies again, validates every row
   and reports errors by file and transformation. An evaluator can inspect
   a failing pair, change the scanner and replay the same inputs. Record the
   revision, seed, environment and tool settings alongside each report.

## Platform delivery

These priorities govern the platform. The research milestones above govern
what the benchmark can verify. Adding a catalog leaves the existing suite
definitions, submission formats and offline comparison commands intact.

| Priority | Deliverable | Proof it works |
| --- | --- | --- |
| P0 | Register immutable benchmark releases, scanner builds, settings, input snapshots and private verified truth. | Keep distinct cases with identical bytes. Import historical artifacts without guessing missing provenance. |
| P0 | Pin the [CycloneDX asset vocabulary and normalization rules](PLATFORM.md#cyclonedx-compatibility). The [v1 generation profile](README.md#generate-with-cyclonedx) is available in the CLI. | Replay both suites byte-for-byte with reordered assets and aliases. Reject conflicting variants without changing the score contract. |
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

## v0.2 acceptance criteria

The [runnable suites](README.md) cover these first checks in `tests/`.

- Preserve the default 24-file suite, its 72 decisions and its JSON contract.
- Cover all six directed SHA-2 substitutions with the comment held fixed.
  A complete correct submission passes six pairs. The keyword baseline passes zero.
- Reject stale usage, incorrect mentions and changes to a pair even when the
  source digest and labels have been updated together.
- Report usage and mention errors separately. Require both endpoints and
  both roles for pair credit.

Next, extend classification to strings and unused imports in a separately
versioned suite. Then tackle cross-file resolution in v0.3 with a caller and
provider, a verified import path and a control where the call is removed.
Keep unresolved relationships outside the score.
