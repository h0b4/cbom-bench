"""Suites added after the two original v1 suites.

Each suite is a package. Its ``__init__`` names the suite, its roles and its
vocabulary. ``generate.build(seed)`` returns the sources with a statement of
intent. ``verify.inspect(seed, sources)`` derives the same case table from the
bytes alone and ``verify.pairs(cases)`` lists the files each paired check needs.
A verifier never imports a generator.
"""

from importlib import import_module

PACKAGES = {
    "python-hash-semantics-v1": "semantics",
    "python-hash-crossfile-v1": "crossfile",
    "python-hash-libraries-v1": "libraries",
    "python-apps-v1": "pyapps",
    "python-apps-hard-v1": "pyhard",
    "python-repo-v1": "pyrepo",
    "javascript-apps-v1": "jsapps",
    "java-apps-v1": "javaapps",
}


def load(suite):
    """Return the suite package, or None for a suite this registry does not hold."""
    name = PACKAGES.get(suite)
    return import_module(f"{__name__}.{name}") if name else None


def part(suite, module):
    return import_module(f"{__name__}.{PACKAGES[suite]}.{module}")
