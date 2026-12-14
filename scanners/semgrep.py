"""tools=directory with semgrep-venv, rules=local config directory.
Optional exclude=path to whitespace-separated rule IDs. Only the rule ID
identifies an algorithm. Matched source, examples and advice do not.
Require error-free JSON and an exact paths.scanned list from verbose mode.
"""

import hashlib
import json
import re
from pathlib import Path

from .cbomkit import _file, _run, _variant

NAME = "semgrep"
CLAIMS = "A matching rule ID naming a specific SHA-2 variant counts in its reported file after verbose scan coverage is confirmed."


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


def adapter(output, *, tools, rules, exclude=None):
    output = output.resolve()
    binary = Path(tools).resolve() / "semgrep-venv/bin/semgrep"

    def invoke(directory):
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
        log = _run(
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
            json.loads(result.read_text()),
            log,
            [p.name for p in directory.iterdir()],
            directory,
        )

    return invoke


def rows(result, log, names, directory="sources"):
    try:
        paths = result["paths"]
        if (
            result["errors"] != []
            or paths.get("skipped", []) != []
            or not isinstance(paths["scanned"], list)
            or not isinstance(result["results"], list)
            or "Scan completed successfully" not in log
            or not re.search(rf"Ran [1-9]\d* rules? on {len(names)} files?\b", log)
            or re.search(
                r"failed|timed out|timeout|exception|\berror\b|skipped .*\.py|\.py .*skipped",
                log,
                re.IGNORECASE,
            )
        ):
            raise ValueError("incomplete Semgrep scan")
        scanned = [_file(path, names, directory) for path in paths["scanned"]]
        if sorted(scanned) != sorted(names):
            raise ValueError("incomplete Semgrep file coverage")
        found = {name: set() for name in names}
        for finding in result["results"]:
            name = _file(finding["path"], names, directory)
            rule = finding["check_id"]
            if not isinstance(rule, str) or not rule:
                raise ValueError("missing rule ID")
            matches = re.findall(
                r"(?<![a-z0-9])sha[-_]?(?:512[/_-](?:224|256)|224|256|384|512|2)(?![a-z0-9])",
                rule,
                re.IGNORECASE,
            )
            if len(matches) > 1:
                raise ValueError(f"unresolved rule ID {rule}")
            if matches and (variant := _variant(matches[0])):
                found[name].add(variant)
        return {name: {"uses": sorted(ids)} for name, ids in found.items()}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed Semgrep output") from exc
