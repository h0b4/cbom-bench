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

## Starting point for v0.2

The [first suite](README.md) scores file-level usage for three SHA-2 algorithms
in 24 Python files. It already pairs direct calls with aliases, wrappers,
additional comments and removed calls. Changing the seed varies names and
decoys within those fixed structures. The verifier inspects syntax and checks
reference digests. It does not execute generated files.

A useful next experiment is to replace SHA-256 with SHA-512 in a call while
leaving a SHA-256 comment intact. The usage claim should move to SHA-512.
The mention should remain SHA-256. Verify both roles independently and require
both sides of the pair to be correct. Include a mutation test where an
incorrect role or a stale expected algorithm causes verification to fail.

Keep the current suite reproducible. Give expanded claims a versioned contract
and report role accuracy separately from the existing usage metric.
