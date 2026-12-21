# Comparing scanners

Campaigns run many scanners on frozen suites with repeats and seeds, and draw the comparison
pages. This page also covers the model scanner and the results site. The [guide](guide.md) has
single runs.

## Compare many scanners with repeats

A campaign runs every scanner on every suite several times and survives any
interruption. Write a plan, then init, run and report.

```json
{
  "repeats": 20,
  "suites": [{"id": "python-apps-v1", "seed": 42}],
  "scanners": [
    {"name": "keywords", "label": "Keyword baseline", "adapter": "cbom_bench.baseline"},
    {"name": "claude-haiku", "label": "Claude Haiku", "adapter": "scanners.llm", "parallel": 2,
     "options": {"backend": "claude", "model": "haiku"}}
  ]
}
```

```sh
python3 -m cbom_bench campaign init runs/campaign --plan plan.json
python3 -m cbom_bench campaign run runs/campaign --jobs 8
python3 -m cbom_bench campaign status runs/campaign
python3 -m cbom_bench campaign report runs/campaign
```

`init` generates and verifies each suite once and freezes it by digest.
`run` does one attempt per suite, scanner and repeat, breadth first, and
skips every attempt that already completed. Run it again after a crash, a
usage limit or a reboot and it continues. A failed attempt is kept beside
the others and tried again. `init` with a longer plan adds suites, scanners
or repeats to the same campaign. `report` writes `comparison.html` and
`summary.json` from whatever has completed. The page looks like the offline
explorer and follows the light or dark setting of the system. It opens with
the scanner that answers the most applications exactly, among those that ran
every suite, then one bar per scanner over all suites. A table gives what a
run takes: wall-clock time, tokens and the cost the model client reports,
per 1,000 applications, and how many answers changed between repeats. Each
suite then has one table per role with exact applications, twin pairs and
the share found or wrongly claimed for every trait. The last line names the
machines the runs used. Precision, recall and F1 of every run are in
`summary.json`.

Repeats of one frozen suite show how much a scanner's own answers vary on
the same input. They say nothing about another draw of applications. For
that, make a second campaign from the same plan with other seeds and put
the campaigns on one page. A suite entry also takes `"limit": 200` to
freeze only its first 200 applications, in whole twin pairs.

```sh
python3 -m cbom_bench campaign init runs/seed-43 --plan plan-43.json
python3 -m cbom_bench campaign run runs/seed-43
python3 -m cbom_bench campaign report runs/campaign --also runs/seed-43
```

Each figure on the combined page is the mean over seeds of each seed's
mean, with the lowest and highest single run. An answer counts as changed
only between repeats of one seed.

## Find the cheapest scanner that is level with the best

`campaign frontier` answers which scanner is the cheapest that is not
measurably worse than the best.

```sh
python3 -m cbom_bench campaign frontier runs/models --also runs/tools
```

It compares scanners on the repositories that all of them completed, at the
same seed, and counts a repository as right when every one of its cases is.
For each scanner it prints the repositories only the best got right, those
only this scanner got right, and the chance of a split that uneven between
two equally good scanners, by the exact sign test. A scanner is level with
the best at a chance of 0.05 or more. On few repositories that is weak
evidence, which is why both counts are printed. The pick is the level
scanner with the lowest reported cost per repository. A scanner that
reports no cost is never treated as free.

## Model scanners

`scanners.llm` asks a language model through the `claude` or `codex` client.
Every request is a new process in an empty directory, with no session, no
memory and no tools. The model gets the role definitions, the ids in scope
and the sources. Every answer is cached under the campaign by model, prompt
and repeat, so a stopped run repeats no request and each repeat is a fresh
sample. Two options decide how much the model sees:

- `batch` is the number of projects in one request, 8 unless set. A model
  that reads generated projects side by side can learn the generator's
  habits from the neighbours, which a scanner that sees one project at a
  time cannot. Set `batch` to 1 for a fair comparison. Larger batches only
  save tokens.
- `prompt` is `briefed` unless set: the model is told which constructs
  count and which do not, such as dead code and names in comments. `plain`
  gives one sentence per role. No other scanner is told the rules, so the
  two prompts show how much of a model's score is the briefing.

On `python-repo-v1`, the adapter asks a model about one repository per request and reads one
answer per component. `"read": "slice"` sends only the files that a parser
picks: those that name an algorithm or a cryptographic library, the import
path from the entry point to each, and what the files on that path import.
That is about a quarter of a 100-file repository and a tenth of a
10,000-file one, and what is left out the model never sees. `window` is
the most characters of source one request may carry, 600,000 unless set. A
repository beyond it fails the run and is never cut short.

Model runs cost tokens: 6,100 projects take 6,100 requests per repeat at
`batch` 1.

`"backend": "http"` posts each request to any server that speaks the
OpenAI chat-completions protocol, such as a local model server or a small
hosted model. `url` is the base URL, to which the adapter adds
`/chat/completions`, and `model` is required. `key_env` names the
environment variable that holds the key; the key itself is never written,
and without `key_env` no key is sent. `price_in` and `price_out`, in US
dollars per million input and output tokens, give each request a cost from
the token counts the server reports; without them the run has no cost, not
a cost of zero. `max_tokens`, `temperature` and `json`, which asks for a
JSON object, are sent only when set. A busy server, a server error or a
timeout is tried again up to five times, and then the scan fails. The
backend offers no tools and refuses an answer that calls one. The endpoint,
model and every setting that can change an answer are part of the cache
key and the scanner's identity. When the URL is not on this machine, the
sources leave it.

```json
{"name": "qwen-local", "label": "Qwen 7B, local", "adapter": "scanners.llm", "parallel": 2,
 "options": {"backend": "http", "url": "http://127.0.0.1:8000/v1", "model": "qwen2.5-7b-instruct",
             "prompt": "compact", "batch": 1, "temperature": 0, "price_in": 0, "price_out": 0}}
```

`"prompt": "compact"` gives the rules of `briefed` in 1,260 characters
instead of 2,000, counted with the Python suite's ids, and asks for minified JSON with two disjoint lists per project,
`used` and `unused`, and nothing else. `present` is read as both lists and
`uses` as the first, so the answer holds each id once and the model has no
room for explanations. An answer in another shape is unreadable and is
asked again. For a comparison of speed and cost, the adapter reports for
every backend the requests, input and output tokens, the cost where it is
known, the total model seconds and the median and 95th percentile of
seconds per request.

## Publish a results site

`campaign site` writes a front page and one comparison page for every group
of campaigns that a site plan names.

```json
{
  "repository": "https://github.com/h0b4/cbom-bench",
  "updated": "21 December 2026",
  "pages": [
    {"name": "applications", "title": "Small applications",
     "about": "Projects of two to nine files.",
     "campaigns": ["runs/campaign", "runs/seed-43"]},
    {"name": "repositories", "title": "Repositories with dependencies",
     "campaigns": ["runs/repo"]}
  ]
}
```

```sh
python3 -m cbom_bench campaign site runs/site --plan site.json
```

A page is what `campaign report` draws for its first campaign with the
others given as `--also`, so the campaigns of one page hold the same suites
at different seeds. The name in its top bar opens the front page. The front
page gives each page one picture: for application suites the share answered
exactly, in the role that the most scanners claim, and for repositories the
precision and the repositories entirely right at every size. A scanner that
ran on fewer seeds or suites than the page covers says so under its name.

`title`, `about` and `updated` are the plan's words and are shown as written.
Every number comes from the campaigns. A campaign directory that is missing
stops the command before it writes anything. The output is static
HTML with no outside requests, plus an empty `.nojekyll` so that GitHub Pages
serves the files as they are. Building into the same directory replaces the
pages.
