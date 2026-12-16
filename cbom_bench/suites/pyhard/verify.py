"""Check the workload and derive both roles from the source of each twin."""

from ... import apps
from ..pyapps.evaluate import require
from ..pyapps.verify import derive
from . import ID, PROJECTS

DRIFT = 12  # maximum span replaced on either side of the one edited line


def near(first, second):
    if first.keys() != second.keys():
        return False
    changed = [path for path in first if first[path] != second[path]]
    if len(changed) != 1:
        return False
    path = changed[0]
    left, right = first[path], second[path]
    start = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b), min(len(left), len(right)))
    left, right = left[start:], right[start:]
    while left and right and left[-1] == right[-1]:
        left, right = left[:-1], right[:-1]
    return max(len(left), len(right)) <= DRIFT and "\n" not in left + right


def inspect(seed, sources):
    # The whole suite, or its first projects when a run was cut to a sample. Twins stay together.
    require(0 < len(sources) <= PROJECTS and len(sources) % 2 == 0, f"expected whole twin pairs, at most {PROJECTS} projects")
    order = [apps.project_name(ID, seed, index) for index in range(len(sources))]
    require(set(order) == sources.keys(), "seed or case mismatch")
    cases = {}
    for index, project in enumerate(order):
        files = sources[project]
        if index % 2:
            require(near(sources[order[index - 1]], files), f"twins drift apart at {project}")
        try:
            case = derive(files)
        except (ValueError, SyntaxError, RecursionError, LookupError, TypeError, AttributeError) as error:
            raise ValueError(f"{error} in {project}") from None
        cases[project] = {**case, "index": index, "pair": index // 2}
    return cases


pairs = apps.pairs
