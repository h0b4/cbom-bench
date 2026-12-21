# CBOM Bench platform specification

**Design agreed for planning. Implementation pending**, with one exception:
the CLI already writes the [portable attempt record](#cli-and-platform-boundary).
The platform keeps the history of experiments. The
[standalone CLI](docs/guide.md#compare-runs) already compares named submissions on
one verified suite and produces offline reports. It remains usable without a
catalog, server, account or network connection.

The first question the platform must answer is **did this scanner release
regress on the same test?** A useful answer identifies the builds, the shared
test, the changed decisions and the evidence. If the history cannot answer the
question, show the missing evidence and the smallest experiment that can.

## A release decision

Suppose both the scanner and the benchmark shipped a new version. The team
tested each scanner against the benchmark current at the time.

| Scanner | Benchmark 1 | Benchmark 2 |
| --- | --- | --- |
| Previous build | Saved | **Run this first** |
| Current build | Optional replay | Saved |

The two saved scores alone cannot isolate a scanner change. Open the current
build in **Scanners**, choose **Compare with previous release**, and pin
benchmark 2. Show the missing cell. Prepare a replay of the previous build
with the same inputs, settings and grading rules as the current build. If
only benchmark 1 can be replayed, offer the reverse experiment and label
the conclusion as applying to benchmark 1.

Once a column is complete, compare its builds and open a new error in
**Inspector**. A complete row lets a benchmark author examine what changed in
coverage while holding the build fixed. Filling all four cells lets the team
check whether the observed build difference depends on the benchmark. A
change in the metric definition still requires a common grading rule.

## Product surfaces

| Screen | What the user sees first | Next action |
| --- | --- | --- |
| Overview | Recent experiments, failed attempts, missing evaluations and regressions on comparable inputs. Show the active scope and date range. | Resume an experiment or open a coverage gap. |
| Scanners | One scanner's ordered releases, build identities, settings, repeat counts and quality history on a pinned benchmark. Break the trend where comparability ends. | Compare releases or inspect the first affected build. |
| Benchmarks | The question, verified scope, unknowns, releases, case changes and datasets. A coverage table puts builds on rows and releases on columns. | Inspect what changed or prepare a missing evaluation. |
| Experiments | Selected builds and configurations, the reference, common inputs, eligibility reasons and denominators. | Compare any number of eligible results, save the selection or prepare replays. |
| Inspector | A decision, its input and context, verified answer, evidence, normalized claims and the original finding if retained. | Trace a discrepancy to its attempt, reopen a pair or export a focused report. |

Coverage cells show completed and planned repetitions, failures, and the
input and scoring revisions behind a score. Distinguish untested, pending,
failed, unsupported and invalid. A missing score displays a reason. A valid
zero is a result. Preserve filters, selection and reference on drill-down and
return. Keep the CLI report's Overview and Inspector as views of one
exported selection.

## Records and identity

A **scan** is one execution of a scanner. An **evaluation** is a score
derived from a validated interpretation of a scan. An **experiment** specifies
which executions answer a question. A CLI run label names a row for readers.
It cannot establish any of these identities.

| Record | What is pinned |
| --- | --- |
| Benchmark family and release | Stable family ID, immutable release ID, specification, generator revision, scenario definitions, transformations, vocabulary and predecessor links. |
| Input snapshot | Canonical inventory of scanner-visible relative paths, byte digests, dependencies and relevant project context. Record the release, seed and generator that produced it. |
| Case and variant | Stable scenario and variant IDs for following intent across releases. Concrete revision, snapshot membership, input context, pair endpoints and lineage for splits, merges or replacements. |
| Verified truth | Snapshot, release, verifier revision, evidence digests and verified positive, negative or unknown status for each decision. |
| Scoring contract | Versioned roles, decision keys, metric definitions, pair rules, inclusion policy, weights, aggregation and scorer revision. |
| Scanner build and configuration | Scanner ID, immutable build digest, display version, release order, settings, model or ruleset, execution environment and options. Exclude secrets. |
| Experiment revision | Question, dimensions allowed to vary, planned build and input combinations, grading contract, independent repeats and retry policy. |
| Attempt | Unique execution ID, planned combination and repeat index, build, settings, snapshot, timestamps, outcome, retry parent, diagnostics and raw output references. |
| Submission | Attempt ID, adapter and mapping revision, normalized claims digest, validation outcome and diagnostics. |
| Evaluation | Submission ID, verified truth ID, scoring contract ID, summary counts, coverage and references to decision-level results. |
| Saved comparison | Ordered evaluation IDs, reference, question, policy version, selected population, mappings, exclusions with reasons, repeat selection and aggregation. |

Use opaque IDs for events and immutable revisions. Use content digests to
verify and reuse artifact bytes. For an inventory digest, version the encoding,
sort by relative path and preserve every entry. Keep paths and bytes exactly
as the scanner saw them. The private case mapping and truth stay outside the
scanner input. Freeze the revisions behind a published result. Corrections
create linked successors and leave the original available for audit.

Two existing fixtures illustrate the identity rules.

- The usage suite at seed 42 has 24 cases and 22 distinct source digests.
  Three removed-call controls share identical bytes and have different pair
  memberships. All three count.
- In the roles suite, seeds 42 and 43 produce the same nine source bodies
  under different paths. A path-based subtraction of keyword errors would
  report 15 fixes and 15 new errors. The CLI correctly rejects the mismatched
  inputs. The platform must establish equivalence before aligning them.

## CycloneDX compatibility

**P0 uses CycloneDX as the asset vocabulary.** The
[generation profile](docs/guide.md#generate-with-cyclonedx) implements a local
subset of the [CycloneDX Cryptography Registry](https://cyclonedx.org/registry/cryptography/).
Pin three independent versions for replay. The JSON schema is CycloneDX
`1.7`. The catalog properties `cbom-bench:registry` and `cbom-bench:mapping`
identify the local subset `sha2-v1` and alias mapping `hashlib-v1`.
These two revision names belong to CBOM Bench. If omitted on input the
current v1 profile applies. Reject conflicting revisions. Record the effective
versions and catalog digest with a benchmark release when ingesting it.

| Layer | Authority |
| --- | --- |
| Asset definition | The registry identifies the family, variant, primitive and function. SHA-256 maps to the internal identifier `sha256`. SHA-512/256 is a different algorithm. |
| Scenario | The suite controls language, library, source structure, decoys, controls and pair membership. A wrapper and a direct call can produce identical inventories. |
| Verification | The independent verifier checks the generated program. The catalog supplies no truth labels, negative assertions or runtime observations. |
| Scanner evidence | An adapter must identify the subject, role and completed scope before its findings are eligible for that metric. A component occurrence alone cannot distinguish a call from a mention. An adapter that counts occurrences as usage claims says so in its claim rule. The rule travels with every attempt, and the result is read as an interpretation of an inventory. A role the tool cannot claim stays unscored. |

**P1 adds scanner CBOM import, verified inventory export and a separate
compliance benchmark.** Retain the original document by digest and version
the adapter. Map assets and relationships only where their meaning matches
the scored question. A library providing an algorithm does not establish
that the application calls it. Preserve unmapped observations and diagnostics.
A project-level list without file evidence cannot enter file-level scoring.
An omitted asset cannot prove successful scanning of a file. Support native
scanner adapters alongside CycloneDX.

Export representable verified assets with evidence references. Keep negative
decisions, unknowns, coverage and pair rules in the accompanying benchmark
records. Measure schema conformance and reference integrity separately from
discovery quality. Test a valid CBOM with a wrong algorithm and a malformed
CBOM with a correct underlying scanner finding. The two tests should expose
different defects. Keep private exports away from scanners during evaluation.

## Ingestion and replay

1. Register the benchmark release and public snapshot. Verify independently.
   Store the private manifest and evidence separately. A verification failure
   blocks scoring. Keep unknown decisions outside the score and count them.
2. Plan each build, snapshot, configuration and repeat. Give only public
   sources to the scanner. Persist an attempt even on timeout or failure.
   Record unsupported capability separately from execution failure.
3. Retain raw output when available. Validate complete, digest-bound claims
   against the selected snapshot and role contract. Missing or stale rows
   invalidate the submission. Only a confirmed completed scan can claim
   zero findings. A digest alone cannot prove a file was processed.
4. Score valid submissions through the same verified semantics as the CLI.
   Save sufficient counts to reconstruct metrics, including denominators,
   and link each discrepancy to evidence. Publish the evaluation and its
   summary atomically.
5. Resolve selected evaluations into a comparison. Save the resolved IDs and
   exclusions so a later import, correction or release cannot rewrite it.
   Refreshing creates a new selection.

An execution moves from pending to running and then to completed, failed or
cancelled. A completed execution can still yield an invalid submission.
Reimporting an identical event ID and payload is a no-op. Reject a conflicting
payload for that event ID. Deduplicate evaluations by submission, truth and
scoring contract. A retry gets a new attempt ID under the same repetition.
An independent repeat gets a new repetition index.

| What changed? | Earliest reusable evidence | Action |
| --- | --- | --- |
| Display name or filter | Saved evaluation | Query again. |
| Scorer or corrected truth | Valid claims covering the required decisions | Verify the applicable truth and create a new evaluation. |
| Adapter or interpretation | Raw output containing the required observations | Normalize again, validate and evaluate. |
| Inputs, scanner build, execution settings or required observations missing from saved output | Pinned public inputs and executable build | Run a new attempt or mark the replay unavailable. |

For legacy imports, retain original artifacts, mark unknown provenance and
report which actions are possible. A claims file can support local scoring
without proving the scanner build. Never infer a release from a label, path or
import date. Reproducing a score from saved claims and repeating a potentially
nondeterministic scan are distinct operations.

## CLI and platform boundary

The first integration is a versioned, portable record of an attempt.
`cbom-bench run` writes it as `attempt.json` with schema
`cbom-bench/attempt/v1`, for failed scans too. It holds an attempt ID, the
repeat index, the tool's name, version and settings, the adapter, its claim
rule and the names of the options it was given, the benchmark version and
commit, an inventory digest of the bytes the scanner was given, timestamps,
the machine's processor, core count, memory, GPUs and starting load, the
outcome and a digest of each retained file. Option values stay out of
the record. The adapter runs in the benchmark process and is trusted code. It holds no seed, case label or answer. Keep it beside the
existing outputs. Leave the scanner submission JSON, the two-file comparison
JSON and the offline HTML format independent of the catalog. The platform
can import a local execution after it finishes. Running scanners through a
central scheduler is optional.

| Operation | Input | Required result |
| --- | --- | --- |
| Import | Schema version, producer and event IDs, attempt metadata, pinned input and build references, outcome and artifact inventory with digests | Stable IDs, validation diagnostics and remaining replay options. Reject an unsupported schema or digest mismatch before publishing a result. |
| Find history | Scanner, release line, benchmark, settings, status and page cursor | Ordered summary rows with counts, provenance and next cursor. Detailed evidence stays unloaded. |
| Plan comparison | Question, selected IDs, reference, role scope and repeat policy | Eligibility for the full selection, reasons, common population, exclusions and proposed replay inputs. Planning launches no scans. |
| Save comparison | Accepted plan with resolved evaluation IDs | Immutable selection ID, metrics and changes that can be reopened without resolving a moving label such as “latest”. |
| Inspect or export | Selection ID and optional decision key | Evidence links for the chosen decision or a bounded report with its scope and provenance. |

The catalog owns history and selection. The benchmark engine owns verification,
scoring and decision differences. A UI can request a new reference without
defining its own grading rules. Import treats a supplied score as a recorded
claim until the evaluator has verified the inputs and reproduced the result.
Private evidence, diagnostics and raw artifacts stay local by default.

## Comparison contract

All questions use one eligibility check and one set of decision rules.
The question determines which differences are intentional.

| Question | Vary | Hold fixed |
| --- | --- | --- |
| Did this release regress? | Scanner build within one scanner | Settings, environment, adapter mapping, inputs, truth and scoring |
| Which tool works better here? | Scanner pipelines, with each adapter and configuration disclosed | Inputs, verified decisions, role semantics and scoring |
| Does this setting help? | Declared configuration fields | Build, other settings, environment, adapter, inputs, truth and scoring |
| How did the benchmark evolve? | Benchmark releases and input populations | Scanner pipeline. Report coverage changes separately from quality on common decisions. |

Resolve **previous** by the scanner's declared release order within the selected
release line. Show the actual predecessor even if its evaluation is missing.
Offer an older compatible build by name as an explicit alternative. If order
is unknown or ambiguous, require an explicit reference for a release claim.

### Eligibility before arithmetic

1. **Direct.** Every selected evaluation has the same scanner-visible inputs,
   decision identities, verified answers, role scope, scoring and aggregation.
   Check all fixed dimensions for the chosen question. Disclose intentional
   differences. With changed settings, describe a pipeline comparison unless
   a controlled release comparison can be established.
2. **Matched subset.** Offer this explicitly when a versioned mapping proves
   one-to-one correspondence, equivalent scanner-visible context and compatible
   truth and scoring for a subset. Intersect across **all** selected evaluations
   once. Recompute every metric on that common population. Show retained
   decisions over each original denominator and list added, removed, changed,
   ambiguous and unknown items. Count complete pairs only. A changed project
   dependency or path can invalidate a match even with identical file bytes.
3. **Separate results.** If provenance is insufficient, grading differs,
   context is unresolved or the intersection is empty, show individual results
   and reasons. Suppress the affected delta, ranking and connecting trend line.
   Offer the smallest valid replay. Never silently drop an incompatible row.

Changing the reference leaves the selected population and each score fixed.
Adding a participant can shrink the common population. Show the change and
recompute all rows before saving. If A and B share 20 eligible cases
and only 12 also match C, every three-way subset score uses the same 12.

### Counting and repeats

For each verified decision, use the suite's subject, role and algorithm key.
A discrepancy also records extra or missing. Relative to the reference error
set R and a selected row's error set S, fixed errors are R minus S, new errors
are S minus R and persistent errors are their intersection. The CLI's JSON
names persistent errors `unchanged`. Preserve separate counts for affected
files, decisions and complete pairs. Compare runs only on roles that every
selected run claims. Agreement between scanners supplies no ground truth.

Select at most one successful evaluation per planned repetition under the
declared retry policy. Keep all failures visible. For repeated scans show
planned, successful and failed counts, the spread of scores and per-decision
error frequencies. Report paired changes only for explicitly matched repeats.
Avoid collapsing multiple outcomes into a single invented scan. If pooling
precision or recall, sum the underlying counts before division. Label
equal-weight averages separately. Undefined ratios remain undefined.

**A scanner whose output can vary needs a rule before a release claim.**
Require at least three completed repeats of each build on the same inputs.
A decision is fixed or new only when it is wrong in every completed repeat
of one build and right in every completed repeat of the other. Report any
other difference as unstable and keep it out of both counts. A single run
supports a statement about that run alone. `cbom-bench run --repeats`
records the repeats and the decisions that changed between them.

**A published result is one the evaluator executed or reproduced.** Digests
bind claims to input bytes. They cannot show that a scanner ran. An imported
claims file stays a recorded claim until the named build has been run again
on the pinned inputs.

## Delivery and acceptance

The platform is an optional consumer of benchmark artifacts. Keep generation,
verification, scanner adapters and scoring independent of storage and UI.
The [roadmap](ROADMAP.md#platform-delivery) sets delivery order.

**P0 storage choice for the prototype.** Start with one writer, an indexed
SQLite catalog and immutable files addressed by digest. Stage and verify
artifacts before committing references. Keep source, raw output and private
evidence out of history queries. Index build history, snapshot and grading
compatibility, and attempt status. Page summaries in a deterministic order
with an ID tie-breaker. Fetch detailed evidence on demand. Compute changes
for the selected rows without storing every pairwise comparison.

**First end-to-end acceptance test.** Import a previous build and a current
build tested on different benchmark releases. The system must explain the
gap, identify the missing scan, accept its result and reproduce the CLI's
direct comparison on the shared release. Save the selection, import a later
build, correct the grader and reopen the original selection unchanged.

| Additional test | Pass condition |
| --- | --- |
| Crash, duplicate import, retry and repeat | No partial published evaluation, double count or lost failure. A repeat survives even when its artifacts are byte-identical. |
| Bad evidence, incomplete scan or unknown decision | No score for invalid input. Unknowns are reported separately. A completed empty submission retains the CLI's undefined precision. |
| Renamed paths, identical controls and changed dependency | No invented fixes, collapsed controls or automatic match across unresolved context. |
| Three builds with different overlap | One common denominator, explicit exclusions and no credit for incomplete pairs. Swapping the reference changes only relative results. |
| Scale trial | Load 300,000 mixed attempts across multiple builds and releases. Measure cold and warm history pages, comparison and evidence retrieval during ingestion. Record latency percentiles, throughput, memory, catalog size and artifact bytes separately. Verify the first page reads only bounded summaries. |

The scale trial is a validation target. The figure of 300,000 attempts is a
working assumption for a shared deployment. Replace it with a measured
workload before using it to size anything. Decide shared deployment, worker
concurrency, retention and latency targets from that workload. CI gates and
public publication remain P2.
