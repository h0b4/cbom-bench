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
| Researcher comparing approaches | Which transformations explain the difference between two tools on identical inputs? | Reproduce the difference and publish the scope, evidence and settings. |
| Suite author proposing a challenge | Can an independent program verify the intended answer and reject a plausible wrong one? | Add the scenario and mutation tests, or document the unresolved question as unknown. |

Start with the scanner developer. They can use one failing file immediately,
even before public comparisons or third-party adapters exist.

## One example across the interfaces

A Python file calls SHA-512 and has a commented example of SHA-256. The
keyword scanner claims both are used. It found the real call and also raised
a false alarm. Its recall on the usage suite is perfect, yet half its usage
claims are wrong. This is why a user needs both the summary and the example.

| Interface available today | User question | How to get an answer |
| --- | --- | --- |
| [Quickstart](README.md#run-the-first-suite) | Can I try this without installing a scanner? | Run the bundled baseline and check the expected counts. |
| CLI | What can I test? | Use `--help` to find the steps. Choose usage for calls versus decoys, or roles for a call that changes under a fixed comment. |
| Source directory and [JSON contract](README.md#connect-a-scanner) | How do I bring my tool? | Scan only the sources. Convert public findings to complete, digest-bound rows. Start with usage if the tool cannot classify comments. |
| Score JSON | What was wrong? | Open a failure by path. `extra` lists false claims and `missing` lists missed ones. Inspect the corresponding source. |
| [Private evidence](README.md#audit-a-run) | Why should I trust the expected answer? | Match path, algorithm and role. Check the digest, verdict and verifier. Replay verification. |
| Tests and [roadmap](ROADMAP.md) | Can I contribute a difficult case? | Define the property and its limits. Show a valid case passes and altered source or truth fails. |

## Comparing two versions today

1. Generate and verify one suite once. Scan the same source bytes with both
   versions. Record the benchmark revision, suite, seed, environment, scanner
   versions and settings. Keep each submission and score separately.
2. Compare the same roles and vocabulary. For each file and algorithm, look
   for errors that appeared or disappeared. A stable total can hide both.
3. Inspect changed files and paired cases. A change that ignores comments
   should remove the extra SHA-256 usage while preserving the SHA-512 call.
   Check that real SHA-256 calls still pass elsewhere.
4. Report invalid runs separately. A skipped file, an unsupported capability
   and a completed scan with zero claims have different meanings.

This is a manual comparison. Results describe the tested cases. The current
Python suites cannot establish production accuracy or runtime execution.

## Interfaces to build next

These are proposed product priorities. Each has a concrete test for usefulness.

1. **Guided CLI demo.** A newcomer runs one command with no scanner setup,
   sees one mistake explained alongside the source, and learns how to rerun it.
2. **Local comparison report.** A developer supplies two compatible runs and
   sees new errors, fixes and unchanged failures by role and transformation.
   Incompatible inputs are identified before any comparison is shown.
3. **Scanner adapters and CI.** A team can reproduce a local run in automation,
   distinguish an invalid scan from a quality regression, and link a failing
   check to the exact example. Teams choose their own acceptance thresholds.
4. **Public results explorer.** An evaluator can select a capability, see which
   tools were tested on comparable inputs, inspect coverage and unknowns, and
   download a replayable evaluation. Publish only completed evaluations.
