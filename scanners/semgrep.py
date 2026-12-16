"""Semgrep OSS with a local ruleset.

Options
  tools    directory containing semgrep-venv
  rules    local config directory
  exclude  optional path to whitespace-separated rule IDs
  jobs     Semgrep's own ``-j``, 1 to 64, default 4

One invocation reads the whole tree. The OSS engine matches each file on its
own, so scanning project by project finds the same and only takes longer.
Semgrep parses Python, Java and JavaScript alike. What it finds in each
depends on the rules it is given.

Only the rule ID, ``check_id``, identifies an algorithm. Matched source,
examples, messages and advice do not. Require error-free JSON and an exact
paths.scanned list in verbose mode.

In a file suite the rule ID must hold one hash token. In a project suite
every in-scope algorithm the rule ID spells counts, so a rule named for AES
in ECB mode lists both. A rule ID that spells two algorithms of one kind,
such as two hashes, names alternatives. Which one matched cannot be told, and
the run stops. A rule ID that spells none makes no claim.
"""

import hashlib
import re
from pathlib import Path

from cbom_bench.assets import HASH_IDS
from cbom_bench.inputs import parse_json
from cbom_bench.vocabulary import identify

from ._local import LANGUAGES, claimed, count, file_name, inputs, run, spelled

NAME = "semgrep"
CLAIMS = (
    "Each finding whose rule ID names an in-scope algorithm is one claim for its "
    "reported file, after verbose scan coverage is confirmed: of usage in a file suite, "
    "where the rule ID must name one hash, and of presence in a project suite, where "
    "every algorithm the rule ID spells counts and a rule ID spelling two of one kind "
    "stops the run."
)
# Two ids of one kind in a rule ID are alternatives and not one construction.
KINDS = (
    {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b"},
    {"aes", "des", "tdes", "rc4", "chacha20"},
    {"ecb", "cbc", "ctr", "gcm"},
    {"rsa", "dsa", "ec", "ed25519", "x25519"},
    {"pbkdf2", "scrypt", "hkdf"},
)
SUFFIXES = "|".join(re.escape(suffix) for suffix in LANGUAGES)
# Keep a truncation suffix in the same token, even when its spelling is
# unknown. SHA-512/t must never be scored as a SHA-512 finding.
HASH_TOKEN = re.compile(
    r"(?<![a-z0-9])(?:sha|md)(?:[-_ ]?\d[a-z0-9]*(?:[/._ -](?:\d+|t))?)?(?![a-z0-9])",
    re.IGNORECASE,
)


def _excluded(exclude):
    return Path(exclude).read_text().split() if exclude else []


def identity(*, tools, rules, exclude=None, jobs="4"):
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
            "jobs": count(jobs),
            "metrics": False,
        },
    }


def adapter(output, *, tools, rules, exclude=None, jobs="4", vocabulary=HASH_IDS, roles=("uses",)):
    output = output.resolve()
    binary = Path(tools).resolve() / "semgrep-venv/bin/semgrep"
    jobs = count(jobs)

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
            str(jobs),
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
            timeout=3600,
        )
        return rows(
            parse_json(result.read_text()),
            log,
            names,
            directory,
            vocabulary=vocabulary,
            roles=roles,
        )

    return invoke


def named(rule, vocabulary, project=False):
    """The ids a rule ID claims, or an error when it cannot be resolved."""
    if not isinstance(rule, str) or not rule:
        raise ValueError("missing rule ID")
    if project:
        ids = spelled(rule, {key for kind in KINDS for key in kind} | {"hmac"})
        if any(len(ids & kind) > 1 for kind in KINDS):
            raise ValueError(f"unresolved rule ID {rule}")
        return ids & set(vocabulary)
    matches = HASH_TOKEN.findall(rule)
    if len(matches) > 1:
        raise ValueError(f"unresolved rule ID {rule}")
    variant = identify(matches[0], vocabulary) if matches else None
    return {variant} if variant else set()


def rows(result, log, names, directory="sources", *, vocabulary=HASH_IDS, roles=("uses",)):
    role = claimed(roles)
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
                r"failed|timed out|timeout|exception|\berror\b|"
                rf"skipped .*(?:{SUFFIXES})\b|(?:{SUFFIXES})\b.*skipped",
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
            found[name].update(named(finding["check_id"], vocabulary, role == "present"))
        return {name: {role: sorted(ids)} for name, ids in found.items()}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("malformed Semgrep output") from exc
