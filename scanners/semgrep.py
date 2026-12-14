"""Semgrep OSS with a local ruleset.

Options
  tools    directory containing semgrep-venv
  rules    local config directory
  exclude  optional path to whitespace-separated rule IDs

Only the rule ID identifies an algorithm. Matched source, examples and advice
do not. Require error-free JSON and an exact paths.scanned list in verbose mode.
"""

import hashlib
import re
from pathlib import Path

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json
from cbom_bench.vocabulary import identify

from ._local import file_name, inputs, run

NAME = "semgrep"
CLAIMS = (
    "A matching rule ID naming a specific in-scope hash counts in its reported file "
    "after verbose scan coverage is confirmed."
)
# Keep a truncation suffix in the same token, even when its spelling is
# unknown. SHA-512/t must never be scored as a SHA-512 finding.
HASH_TOKEN = re.compile(
    r"(?<![a-z0-9])(?:sha|md)(?:[-_ ]?\d[a-z0-9]*(?:[/._ -](?:\d+|t))?)?(?![a-z0-9])",
    re.IGNORECASE,
)


def _excluded(exclude):
    return Path(exclude).read_text().split() if exclude else []


def identity(*, tools, rules, exclude=None):
    (metadata,) = Path(tools).glob(
        "semgrep-venv/lib/python*/site-packages/semgrep-*.dist-info/METADATA"
    )
    version = re.search(r"^Version: (.+)$", metadata.read_text(), re.MULTILINE)[1]
    digest = hashlib.sha256()
    root = Path(rules)
    for path in sorted(root.rglob("*")):
        if path.suffix in (".yaml", ".yml") and path.is_file():
            digest.update(str(path.relative_to(root)).encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return {
        "name": NAME,
        "version": version,
        "settings": {
            "rules_sha256": digest.hexdigest(),
            "exclude": _excluded(exclude),
            "oss_only": True,
            "git_ignore": False,
            "jobs": 4,
            "metrics": False,
        },
    }


def adapter(output, *, tools, rules, exclude=None, vocabulary=HASH_IDS):
    output = output.resolve()
    binary = Path(tools).resolve() / "semgrep-venv/bin/semgrep"

    def invoke(directory):
        names = inputs(directory)
        result = output / "results.json"
        command = [
            binary,
            "scan",
            "--metrics=off",
            "--disable-version-check",
            "--oss-only",
            "--no-git-ignore",
            "--project-root",
            directory,
            "-j",
            "4",
            "--json",
            "--verbose",
            "-o",
            result,
            "--config",
            ".",
        ]
        for rule in _excluded(exclude):
            command.extend(["--exclude-rule", rule])
        log = run(
            output,
            command + [directory],
            {
                "SEMGREP_SETTINGS_FILE": str(output / "settings.yml"),
                "SEMGREP_LOG_FILE": str(output / "semgrep.log"),
                "SEMGREP_VERSION_CACHE_PATH": str(output / "version"),
                "SEMGREP_ENABLE_VERSION_CHECK": "0",
                "SEMGREP_SEND_METRICS": "off",
            },
            Path(rules).resolve(),
        )
        return rows(
            parse_json(result.read_text()),
            log,
            names,
            directory,
            vocabulary=vocabulary,
        )

    return invoke


def rows(result, log, names, directory="sources", *, vocabulary=HASH_IDS):
    try:
        paths = result["paths"]
        if (
            result["errors"] != []
            or paths.get("skipped", []) != []
            or not isinstance(paths["scanned"], list)
            or not isinstance(result["results"], list)
            or result.get("skipped_rules", []) != []
            or "Scan completed successfully" not in log
            # The log's own totals must match the document it came with.
            or re.findall(r"Ran [1-9]\d* rules? on (\d+) files?: (\d+) findings?", log)
            != [(str(len(names)), str(len(result["results"])))]
            or re.search(
                r"failed|timed out|timeout|exception|\berror\b|skipped .*\.py|\.py .*skipped",
                log,
                re.IGNORECASE,
            )
        ):
            raise ValueError("incomplete Semgrep scan")
        scanned = [file_name(path, names, directory) for path in paths["scanned"]]
        if sorted(scanned) != sorted(names):
            raise ValueError("incomplete Semgrep file coverage")
        found = {name: set() for name in names}
        for finding in result["results"]:
            name = file_name(finding["path"], names, directory)
            rule = finding["check_id"]
            if not isinstance(rule, str) or not rule:
                raise ValueError("missing rule ID")
            matches = HASH_TOKEN.findall(rule)
            if len(matches) > 1:
                raise ValueError(f"unresolved rule ID {rule}")
            if matches and (variant := identify(matches[0], vocabulary)):
                found[name].add(variant)
        return {name: {"uses": sorted(ids)} for name, ids in found.items()}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed Semgrep output") from exc
