# What CBOM Bench helps users decide

A scanner reports SHA-256. Did it find a call, an unused import or a comment?
A new scanner version returns fewer results. Did it remove false alarms or
miss real operations? A list of findings alone cannot answer either question.

CBOM Bench gives users controlled source examples with independently checked
answers. The unit of value is **a reproducible example that explains a scanner
mistake or demonstrates a capability**. A score helps users decide which
examples to investigate.

## Who comes here and why

| User and decision | First useful answer | What they do next |
| --- | --- | --- |
| Scanner developer deciding whether to ship a change | Which previously correct cases broke, and which mistakes disappeared? | Inspect a changed example and add a regression test. |
| Security engineer evaluating a tool | Can I rely on its usage claims when comments contain other algorithm names? | Identify claims that need review and test representative code from their own environment. |
| Researcher comparing approaches | Which transformations explain differences across runs on identical inputs? | Reproduce the difference and publish the scope, evidence and settings. |
| Suite author proposing a challenge | Can an independent program verify the intended answer and reject a plausible wrong one? | Add the scenario and mutation tests, or document the unresolved question as unknown. |
| Scanner vendor exporting a CycloneDX CBOM | Is the inventory valid, and did the scanner identify the right assets? | Investigate format defects separately from incorrect discovery in the [planned compliance benchmark](PLATFORM.md#cyclonedx-compatibility). |

Start with the scanner developer. They can inspect one failing file locally
and use it to test a change. The [planned platform](PLATFORM.md) extends that
workflow across releases and preserves the evidence behind each decision.

## One example across the interfaces

A Python file calls SHA-512 and has a commented example of SHA-256. The
keyword scanner claims both are used. It found the real call and also raised
a false alarm. Its recall on the usage suite is perfect, yet half its usage
claims are wrong. This is why a user needs both the summary and the example.

| Interface available today | User question | How to get an answer |
| --- | --- | --- |
| [Quickstart](docs/guide.md#run-the-first-suite) | Can I try this without installing a scanner? | Run the bundled baseline and check the expected counts. |
| [CycloneDX generation catalog](docs/guide.md#generate-with-cyclonedx) | Which assets does the suite exercise? | Inspect the catalog, check variant names and generate the scenarios. |
| CLI | What can I test? | Use `--help` to find the steps. Choose usage for calls versus decoys, roles for a call that changes under a fixed comment, or semantics to separate calls, imports and mentions. |
| [Run command and adapters](docs/guide.md#run-a-scanner) | How does an installed tool do, and what exactly ran? | Run an adapter module. Keep the attempt record with the raw output. Read the adapter's claim rule before the score. |
| Source directory and [JSON contract](docs/suites.md#connect-a-scanner) | How do I bring my tool? | Scan only the sources. Convert public findings to complete, digest-bound rows. Start with usage if the tool cannot classify comments. |
| Score JSON | What was wrong? | Open a failure by path. `extra` lists false claims and `missing` lists missed ones. Inspect the corresponding source. |
| [CLI comparison and offline report](docs/guide.md#compare-runs) | Did a change fix the mistake on these inputs? | Choose a reference, open a change count and compare every submission with the verified answer. |
| [Private evidence](docs/guide.md#audit-a-run) | Why should I trust the expected answer? | Match path, algorithm and role. Check the digest, verdict and verifier. Replay verification. |
| Tests and [roadmap](ROADMAP.md) | Can I contribute a difficult case? | Define the property and its limits. Show a valid case passes and altered source or truth fails. |

## Comparing scanners, versions and settings

1. Generate and verify one suite once. Scan the same source bytes for every
   run. Record the benchmark revision, suite, seed, environment, scanner
   versions and settings. Keep each submission and score separately.
2. Give every submission a name. Choose a previous release or another tool as
   the reference. Each run gets its own score against the verified answers.
   Switching the reference changes only which errors count as fixed, new or
   persistent. A stable total can hide both fixes and regressions.
3. Inspect changed files and paired cases. A change that ignores comments
   should remove the extra SHA-256 usage while preserving the SHA-512 call.
   Check that real SHA-256 calls still pass elsewhere.
4. Report invalid runs separately. A skipped file, an unsupported capability
   and a completed scan with zero claims have different meanings.
5. Repeat a scanner whose output can vary. Count a fix or a regression only
   when every repeat agrees. Report the rest as unstable.

Use the [comparison command](docs/guide.md#compare-runs) to inspect all runs on each
file. Results describe the tested cases. The current Python suites cannot
establish production accuracy. `verify --execute` runs each verified file
once as a script and records which constructors it called. That covers one
workload and says nothing about other inputs or deployments.

## Platform journeys

The [platform screens](PLATFORM.md#product-surfaces) are planned. A local
report opens on the submissions its author chose. The platform helps the
reader find the relevant history and decide which results belong together.

| Starting question | Journey | Useful outcome |
| --- | --- | --- |
| Did this release break something? | Scanners → Experiments → Inspector | A verified regression on shared inputs, or a precise explanation of which evaluation is missing. |
| Which tools handle our cases? | Benchmarks → Experiments → Inspector | Results for all selected tools on a common population, with excluded cases and unsupported capabilities visible. |
| What changed in the benchmark? | Benchmarks → release history → coverage | Added, removed and changed cases, the effect on comparability and the smallest set of replays needed. |
| Can I reproduce a published result? | Overview → saved experiment → Inspector | The original builds, inputs, evidence, grading rules and selection, even after a correction. |

## Standalone interfaces and publication

| Status | Interface | What success looks like |
| --- | --- | --- |
| Available | Guided demo | A newcomer sees a real mistake and a replay command without scanner setup. |
| Available | Offline HTML explorer | A user can filter failures, inspect source and claims, and check evidence without a server. |
| Available | Python adapter SDK and `run` with adapter modules | A developer can submit a complete scan without exposing truth to the scanner, and every attempt leaves a record. |
| Available | Local comparison | A developer can identify fixes and regressions even when totals tie. |
| Planned | CI integration | Teams can set regression thresholds and distinguish invalid scans from failed quality checks. |
| Planned | Public results and datasets | Evaluators can filter by capability, inspect coverage and replay comparable evaluations. |

Delivery order lives in one place, the [roadmap](ROADMAP.md#milestones).

The [platform delivery plan](ROADMAP.md#platform-delivery) tracks the
catalog and history screens separately from the working CLI prototypes.
