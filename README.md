# CBOM Bench

CBOM Bench measures how well a tool finds the cryptography in source code.
It generates programs, derives the right answer for each one from its bytes
with an independent verifier, and scores what a scanner claims against that
answer. Every mistake points to a file you can open.

**[Results](https://h0b4.github.io/cbom-bench/)** ·
[Guide](docs/guide.md) ·
[Suites](docs/suites.md) ·
[Comparing scanners](docs/campaigns.md) ·
[Roadmap](ROADMAP.md)

<a href="https://h0b4.github.io/cbom-bench/#method">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/method-dark.png">
    <img src="docs/images/method-light.png" width="920"
         alt="The verifier finds a SHA-256 call. The keyword scanner reads the same source and also reports SHA-512 from a comment. Scoring marks SHA-256 as found and SHA-512 as extra.">
  </picture>
</a>

[Toggle the comment](https://h0b4.github.io/cbom-bench/#method) to see how
one line changes the scanner's answer while the verified call stays the same.
The [case explorer](https://h0b4.github.io/cbom-bench/cases.html) shows what
each scanner found, missed and added in every case, from a single import to a
call five dependencies deep.

## Why

A cryptography bill of materials (CBOM) lists the algorithms that a piece
of software uses. Teams need one to find weak hashes and ciphers and to
plan the move to post-quantum cryptography. Scanners build it from source
code, and they go wrong in two ways that a list of findings cannot show:

- They report an algorithm that is only named: in a comment, a string, an
  unused import or code that never runs.
- They miss an algorithm that really runs: behind a wrapper, chosen by a
  configuration value, or called five dependencies below the entry point.

Checking a scanner by hand does not scale, and two scanners agreeing proves
nothing. CBOM Bench gives a scanner code whose answer is known for certain.

## How an answer is established

Four steps, kept apart so that no step can lean on another.

1. **Generate.** A suite and a seed give public sources and a private
   manifest. The same revision and seed always give the same bytes.
2. **Verify.** An independent verifier derives every answer from the bytes
   alone. It never imports the generator, and it rejects a program it
   cannot decide.
3. **Scan.** The scanner gets a copy of the sources and nothing else. A
   failed scan has no score. It never counts as an empty answer.
4. **Score.** Each claim is compared with the verified answer: precision,
   recall, cases answered exactly, and twin pairs. Twins are two programs
   that differ by one small edit, and a pair counts only when both are
   right.

Neither a person's label nor a model's judgement sets an answer. What
nobody can verify is kept out of the score as `unknown`.

## Suites

| Suite | Per seed | Question |
| --- | --- | --- |
| `python-hash-v1` | 24 files | Does the file call the hash, or only name it? |
| `python-hash-roles-v1` | 9 files | Does the claim change when only the call changes? |
| `python-hash-semantics-v1` | 30 files | Is it a call, an import or a mention? |
| `python-hash-crossfile-v1` | 18 projects | Does the scanner follow an import to the file that calls? |
| `python-hash-libraries-v1` | 25 files | Is the same hash recognised through two libraries? |
| `python-apps-v1` | 2,400 applications | What does a small application run, and what does it only hold? |
| `javascript-apps-v1` | 1,200 applications | The same for Node.js |
| `java-apps-v1` | 1,500 applications | The same for Java |
| `python-apps-hard-v1` | 1,000 applications | Can the scanner work out what a program computes? |
| `python-repo-v1` | 190 repositories, 92,800 files | Does the answer survive 10,000 files and five levels of dependencies? |

The application and repository suites score up to 26 algorithms: hashes,
HMAC, ciphers, block modes, signatures and key derivation.
[Suites](docs/suites.md) describes each one and how it is verified.

## What the results show

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/results-dark.png">
  <img src="docs/images/results-light.png" width="920"
       alt="Share of small applications that each scanner answers exactly. Keyword search and inventory tools answer between 5 and 30 percent, large language models 97 to 100 percent.">
</picture>

Measured in December 2026. The [results site](https://h0b4.github.io/cbom-bench/)
has every scanner, role, trait, time and cost. The figures below are for
`present`: which algorithms the live code of a program holds, run or not.

- **Keyword search and inventory tools get few applications exactly
  right.** Over 20 seeds of the application suites, the keyword baseline
  answers 15.5% of applications exactly, Semgrep OSS 4.8% and cdxgen 4.7%.
  CBOMkit answers 22.9% on the three suites it ran.
- **Large language models answer small applications almost perfectly.**
  Claude Haiku, Claude Sonnet and gpt-6.1-sol reach 97.5% to 100% on one
  seed. Small applications no longer separate the strongest scanners.
- **Scale breaks precision.** On repositories of 10, 100, 1,000 and 10,000
  files that hold the same cryptographic code, the precision of keyword
  search falls from 67% to 38%, 7% and 0.9%. None of the scanners tested
  that work without a model gets a repository of 1,000 files or more
  entirely right.
- **A small model on a slice of the repository holds at every size.**
  Claude Haiku, given only the files that a parser picks, answers all 190
  repositories of one seed entirely right, at about $0.41 for a 10,000-file
  repository.

Read these numbers with their limits. The code is generated and its
generator is public, so a score here may overestimate how a scanner does on
unseen code. The model results rest on one or two seeds. An inventory tool lists an
algorithm without saying whether the code calls it, and each adapter states
what it counts as a claim.

## Try it

Python 3.11 or newer, and no other package.

```sh
git clone https://github.com/h0b4/cbom-bench
cd cbom-bench
python3 -m cbom_bench demo
```

The demo explains one false alarm and prints the path of a self-contained
HTML report. To run a suite step by step:

```sh
python3 -m cbom_bench generate runs/demo --seed 42
python3 -m cbom_bench verify runs/demo
python3 -m cbom_bench keywords runs/demo/sources > runs/claims.json
python3 -m cbom_bench score runs/demo runs/claims.json
```

The keyword baseline finds all 12 real calls and makes 12 false claims:
precision 0.5, recall 1.0, 12 of 24 files exactly right.

## Test your scanner

An adapter is a small Python module that runs your tool on a directory and
returns the algorithms it claims for each file.

```sh
python3 -m cbom_bench run runs/demo --adapter cbom_bench.baseline -o runs/keywords
```

`run` keeps the tool's raw output, the normalized claims, the score, an
offline report and a record of what ran on which bytes. Adapters for
CBOMkit, cdxgen, Semgrep, Hoba and language models are in `scanners/`.
The guide shows how to [write one](docs/guide.md#run-a-scanner) and how to
[compare two versions of a scanner](docs/guide.md#compare-runs).

## Documentation

| Document | What it covers |
| --- | --- |
| [Guide](docs/guide.md) | The demo and its report, running a suite, adapters, comparing runs, auditing an answer |
| [Suites](docs/suites.md) | What each suite holds, what it scores and how its answers are verified |
| [Comparing scanners](docs/campaigns.md) | Campaigns with repeats and seeds, model scanners, cost, the results site |
| [Roadmap](ROADMAP.md) | Research principles, milestones, acceptance criteria and what comes next |
| [Product guide](PRODUCT.md) | Which question each interface answers |
| [Platform specification](PLATFORM.md) | The planned history of scans and releases |

## Status and roadmap

CBOM Bench is at version 0.2 and under active development. Suite IDs are
stable: an ID changes only when the suite's meaning or case mix changes.

Next, in order: more seeds and scanners on the repository suite, a search
for the cheapest scanner that is not measurably worse than the best, real
repositories with one planted change, and suites for Go, C and C++. The
[roadmap](ROADMAP.md) has the milestones and how each answer will be
established.

## Who maintains it

CBOM Bench is developed alongside the Hoba scanner, which appears in the
results. The benchmark uses none of Hoba's code, taxonomy, prompts or
thresholds, and scores it through the same public adapter interface as
every other tool.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A new suite needs a verifier that
is independent of its generator and tests that feed it deliberately wrong
answers and altered programs.

## License

CBOM Bench is licensed under the [Apache License, Version 2.0](LICENSE).
