# Working on CBOM Bench

Read [README.md](README.md) for the runnable contract and [ROADMAP.md](ROADMAP.md)
for scope, research principles and the next milestone. This repository stands
alone. No sibling checkout, model server or scanner is needed for the baseline.

- Keep generation, independent verification and scoring separate. Every scored
  assertion needs machine-checkable evidence. Preserve unknowns outside the score.
- When adding a construct, test both valid examples and deliberately incorrect
  truth or source. Keep existing suite semantics stable across revisions.
- Pass only generated sources to scanners. Keep manifests and expected claims
  private during scanning. A failed scan must never become an empty finding list.
- Run `python3 -m unittest discover -v` and the README workflow in a fresh
  output directory. Keep generated runs out of version control.
- Keep Apache 2.0 licensing in LICENSE, README and package metadata. Omit
  per-file license headers.
