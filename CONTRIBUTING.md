# Contributing

Thank you for helping. CBOM Bench is useful only while its answers can be
trusted, so a few rules are firm.

## Rules that every change keeps

- **Generation, verification and scoring stay separate.** A verifier derives
  the whole case table from the bytes and never imports its generator.
- **Every scored assertion is machine-checkable.** What cannot be verified
  stays outside the score as `unknown`.
- **A scanner sees only the generated sources.** Manifests and expected
  claims stay private during a scan. A failed scan never becomes an empty
  list of findings.
- **Existing suites keep their meaning.** A change to what a suite means or
  to its case mix needs a new suite ID.
- **No third-party rule packs.** Never add a tool's rule pack or anything
  else under a licence that forbids redistribution. Pass such files to an
  adapter as options.

## Check your change

```sh
python3 -m unittest discover -v
```

Then run the commands of the [guide](docs/guide.md#run-the-first-suite) in a
fresh output directory. Python 3.11 or newer is enough for the Python
suites. The JavaScript and Java suites need Node 18 and a JDK 17 or later,
and their tests are skipped without them. Keep generated runs out of
version control: `runs/` is ignored.

## Add a suite

A suite is a package under `cbom_bench/suites/` with separate `generate`
and `verify` modules and one line in the registry. Test valid examples, and
also truth and source that are deliberately wrong: a verifier must reject
both an incorrect expectation and an altered program.
[Extending the benchmark](docs/guide.md#extending-the-benchmark) has the
details, and the [roadmap](ROADMAP.md) says how the answers of each planned
suite will be established.

## Add a scanner

An adapter is a module under `scanners/`, outside the benchmark package. It
states in `CLAIMS` which output of the tool it counts as a claim, and its
`identity` names the tool's version and every setting that affects results.
See [Run a scanner](docs/guide.md#run-a-scanner).

## Report a wrong answer

If you believe a verified answer is wrong, open an issue with the suite ID,
the seed, the file and the algorithm. A wrong answer is a bug in a
verifier and is treated as one.

## Licence

Contributions are accepted under the [Apache License, Version 2.0](LICENSE).
Files carry no licence header.
