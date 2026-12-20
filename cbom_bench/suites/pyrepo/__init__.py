"""Python repositories with vendored dependencies, from ten files to ten thousand.

Which component of a repository holds each algorithm, and which component
runs it when the entry point runs? The same cryptographic code is placed in
repositories of four sizes, so a change in a scanner's answers between sizes
is the effect of scale. The executed call sits up to five dependencies away
from the entry point.

A repository
------------
A case directory ``sources/<repository>/`` holds Python files only.

``main.py``
    The entry point. The workload is ``python main.py`` from the repository
    root with no arguments and an empty environment. The file begins with
    exactly the five lines of ``HEADER``.

``deps.py``
    The lock. Its whole content is one assignment, ``LOCKED = (...)``, of a
    tuple of string literals. Each is the path ``third_party/<name>-<version>``
    of a dependency directory that exists. No name is locked twice.

``app/``
    The first-party package. Every file outside ``third_party/`` belongs to
    the first-party component, and the only such files are ``main.py``,
    ``deps.py`` and the files under ``app/``.

``third_party/<name>-<version>/<name>/``
    One dependency: a directory named by ``DEPENDENCY`` that holds exactly one
    package, named ``<name>``, with an ``__init__.py``. Two directories may
    carry the same name at different versions.

A *component* is the first-party code or one dependency directory.
``component(path)`` names the component of a file. A case is one component,
keyed ``<repository>/app`` or ``<repository>/third_party/<name>-<version>``.

Imports
-------
When the entry point runs, the import roots are the locked directories and
the repository root. A top-level module name is defined under at most one of
these roots. A dependency that the lock does not list is *unlocked*: nothing
can import it and nothing in it runs. A locked dependency of which no module
is imported during the run is *unloaded*.

A file in an unlocked dependency resolves its own imports against that
dependency's directory first and then against the roots above.

The language is the closed subset of ``python-apps-v1`` with its library
model, applied to every file of every component. The one addition is the
header of ``main.py``. Anything outside the subset is rejected.

Roles
-----
Both roles of ``cbom_bench.apps`` are scored for every component and every
algorithm of its vocabulary. Events and literal sites are those of
``cbom_bench.apps``, taken over the whole repository under the import rules
above. Each belongs to the component of the file that holds its call or
reference expression.

``uses``
    The ids of the events that belong to the component.

``present``
    ``uses`` and the ids of the literal sites that belong to the component.
    An id that an executed ``getattr`` on a library module yields belongs to
    the component of that ``getattr`` call.

So a dependency that calls a constructor it was handed uses the algorithm,
and the component that referred to the constructor holds it without using it.

``unknown`` follows ``cbom_bench.apps`` within each component: an id that an
event or site of the component implies and nothing verifies, and for
``present`` an id that only an unused import of the component binds. When
some executed by-name call anywhere in the repository takes its name from
anything but a string literal on the spot, a string literal of a component
that is as a whole a name the API table accepts, for an algorithm otherwise
absent from that component, is unknown for ``present`` in that component.

Traits
------
For an algorithm a component uses, take every event of the component that
invokes it. The *depth* of an event is the number of distinct components that
own a file on its call stack, less one, and at most five. The name level of
an event is none, ``flow``, ``flow-cross-file`` or ``flow-cross-component``,
each implying the one before, and only the strongest that holds is recorded.
The traits are those of the easiest event: least name level, then least
depth. They are ``depth-N`` and at most one name level.

    ``flow``                  the call expression does not spell the algorithm
    ``flow-cross-file``       and no code token in the calling file spells it
    ``flow-cross-component``  and no code token in the component spells it

For an algorithm a component holds and does not use, exactly one trait, the
first that applies.

    ``unlocked``    the component is an unlocked dependency
    ``unloaded``    the component is an unloaded dependency
    ``dead-call``   a call of the component that names it is never executed
    ``unselected``  its constructor is referenced and never called

For an algorithm that is absent from a component and not unknown there, any
of ``comment``, ``string``, ``identifier`` and ``fake-api`` that apply, each
as ``cbom_bench.apps`` defines it and read over the files of the component.

``form`` is the component's traits in the order of ``TRAITS`` joined by ``+``,
or ``plain``. ``group`` is the size of the repository, ``"<count> files"``.

Sizes, ladders and twins
------------------------
Repository ``i`` is the directory ``repository_name(seed, i)`` and holds
exactly ``place(i)[0]`` files. Every component case carries ``index`` as
``i`` and ``pair`` as ``i // 2``. A suite is all ``REPOSITORIES`` of them, or
the first few in whole pairs when a run is cut to a sample.

Repositories ``2k`` and ``2k + 1`` are twins. They hold the same paths, and
exactly one file differs, by at most ``DRIFT`` changed lines.

A *ladder* is the first twin of one specification at each size it reaches.
Take the first twins of a ladder at two sizes. Every component of the smaller
exists in the larger with the same ``present``, ``uses`` and ``unknown`` and
the same traits for every algorithm it holds. Every component that only the
larger has holds and uses nothing, and has nothing unknown. The same is true
of the second twins.

A pair lists every component of both twins. Its name says what the one change
did to the repository's answers, read as sets of component and algorithm:
``equivalent`` when both roles agree, ``latent`` when only ``present``
differs, ``remove`` when one twin's ``uses`` is a proper subset of the
other's, and ``retarget`` otherwise.
"""

import hashlib
import re

from ... import apps

ID = "python-repo-v1"
UNIT = "project"
EXTENSIONS = (".py",)
ENTRY = "main.py"
# A scanner is started once for every repository, so time and cost are known by size.
INVOCATION = "project"
ROLES = apps.ROLES
VOCABULARY = apps.VOCABULARY
TITLE = "Cryptography in Python repositories and their dependencies"
QUESTION = (
    "Which component of a repository holds each algorithm, and which component "
    "runs it when main.py runs, however large the repository and however deep "
    "the dependency?"
)

HEADER = "import sys\n\nfrom deps import LOCKED\n\nsys.path[:0] = LOCKED\n"
LOCK = "deps.py"
FIRST_PARTY = "app"
VENDOR = "third_party"
DEPENDENCY = re.compile(r"([a-z][a-z0-9_]*)-([0-9]+(?:\.[0-9]+){1,2})")
DRIFT = 2  # changed lines the one differing file of a twin may have

# (files in a repository, ladders that reach this size). Ladder ``n`` reaches
# every size whose count exceeds ``n``, so the first three reach all four.
SIZES = ((10, 40), (100, 40), (1000, 12), (10000, 3))
REPOSITORIES = 2 * sum(ladders for _, ladders in SIZES)
# The group of every case, as the verifier counts it. A score is broken down by it.
GROUPS = tuple(f"{size} files" for size, _ in SIZES)
MAX_DEPTH = 5

USED_TRAITS = tuple(f"depth-{depth}" for depth in range(MAX_DEPTH + 1)) + (
    "flow", "flow-cross-file", "flow-cross-component",
)
LATENT_TRAITS = ("unlocked", "unloaded", "dead-call", "unselected")
ABSENT_TRAITS = apps.ABSENT_TRAITS
TRAITS = USED_TRAITS + LATENT_TRAITS + ABSENT_TRAITS
TRAIT_TITLES = {
    "depth-0": "called in first-party code",
    "depth-1": "called in a direct dependency",
    "depth-2": "called two dependencies deep",
    "depth-3": "called three dependencies deep",
    "depth-4": "called four dependencies deep",
    "depth-5": "called five or more dependencies deep",
    "flow": "name comes from elsewhere in the file",
    "flow-cross-file": "name comes from another file of the component",
    "flow-cross-component": "name comes from another component",
    "unlocked": "in a dependency the lock does not select",
    "unloaded": "in a locked dependency nothing imports",
    "dead-call": apps.TRAIT_TITLES["dead-call"],
    "unselected": apps.TRAIT_TITLES["unselected"],
    **{name: apps.TRAIT_TITLES[name] for name in ABSENT_TRAITS},
}


def repository_name(seed, index):
    return "r" + hashlib.sha256(f"{ID}/{seed}/{index}".encode()).hexdigest()[:12]


def place(index):
    """The size, ladder and twin number of repository ``index``."""
    first = 0
    for files, ladders in SIZES:
        if index < first + 2 * ladders:
            return files, (index - first) // 2, (index - first) % 2
        first += 2 * ladders
    raise ValueError(f"no repository {index}")


def component(path):
    """The component of a file, from its path inside the repository."""
    parts = path.split("/")
    if parts[0] != VENDOR:
        return FIRST_PARTY
    if len(parts) < 3 or not DEPENDENCY.fullmatch(parts[1]):
        raise ValueError(f"unexpected input {path}")
    return f"{VENDOR}/{parts[1]}"


def split(files):
    """Group ``repository/path`` entries by component case, keeping the path inside."""
    cases = {}
    for path, value in files.items():
        repository, separator, inside = path.partition("/")
        if not separator or not inside:
            raise ValueError(f"unexpected input {path}")
        cases.setdefault(f"{repository}/{component(inside)}", {})[inside] = value
    return cases


def form(traits):
    held = {name for names in traits.values() for name in names}
    return "+".join(name for name in TRAITS if name in held) or "plain"
