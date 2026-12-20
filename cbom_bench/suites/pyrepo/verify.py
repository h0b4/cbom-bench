"""Verify the lock and derive each component's answers from the repository.

Interpret the entry point once. Scan all modules, including every unlocked
version, for literal sites. Neither pass imports or executes fixture code.
"""

import ast
import tokenize
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache

from ... import apps
from ..pyapps.evaluate import BINARY, LIMIT, STDLIB, Interpreter, Std, module_name, require
from ..pyapps.model import NAMES
from ..pyapps.verify import Static, drift, fakes, tokens
from . import (
    DRIFT, ENTRY, FIRST_PARTY, HEADER, LOCK, MAX_DEPTH, REPOSITORIES, ROLES,
    VOCABULARY, component, form, place, repository_name,
)

VOCAB = frozenset(VOCABULARY)
LEVELS = (None, "flow", "flow-cross-file", "flow-cross-component")


def lock(text):
    """Read only the single assignment that establishes the search path."""
    body = ast.parse(text).body
    require(
        len(body) == 1 and isinstance(body[0], ast.Assign)
        and len(body[0].targets) == 1 and isinstance(body[0].targets[0], ast.Name)
        and body[0].targets[0].id == "LOCKED" and isinstance(body[0].value, ast.Tuple),
        "expected LOCKED tuple in deps.py",
    )
    locked = set()
    for item in body[0].value.elts:
        require(isinstance(item, ast.Constant) and isinstance(item.value, str), "invalid lock entry")
        require(item.value not in locked, f"duplicate lock entry {item.value}")
        locked.add(item.value)
    return locked


def layout(files):
    """Index modules once. Private roots contain ':' so no source can import them."""
    require(ENTRY in files and files[ENTRY].startswith(HEADER), "missing or altered main.py header")
    require(LOCK in files, "missing deps.py")
    locked = lock(files[LOCK])
    owners, names, roots, private = {}, {}, {}, {}
    for path in files:
        owner = owners[path] = component(path)
        if owner == FIRST_PARTY:
            require(path in (ENTRY, LOCK) or path.startswith(f"{FIRST_PARTY}/"), f"unexpected input {path}")
            relative = path
        else:
            package = owner.split("/")[1].split("-")[0]
            relative = path[len(owner) + 1:]
            require(relative.startswith(f"{package}/"), f"unexpected package in {path}")
            require(f"{owner}/{package}/__init__.py" in files, f"missing __init__.py in {owner}")
        name = module_name(relative)
        if owner != FIRST_PARTY and owner not in locked:
            prefix = private.setdefault(owner, f"{len(private)}:")
            name = prefix + name
        root = name.partition(".")[0]
        require(roots.setdefault(root, owner) == owner, f"multiple import roots for {root}")
        names[path] = name
    require(locked <= set(owners.values()) - {FIRST_PARTY}, "missing locked dependency")
    require(len(set(names.values())) == len(names), "duplicate module")
    return owners, names, set(private)


SYNTAX = (
    ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr,
    ast.FunctionDef, ast.ClassDef, ast.Return, ast.If, ast.For, ast.While, ast.Try,
    ast.Break, ast.Continue, ast.Assert, ast.Raise, ast.Pass,
    ast.Constant, ast.Name, ast.Attribute, ast.Call, ast.BinOp, ast.UnaryOp,
    ast.BoolOp, ast.Compare, ast.IfExp, ast.Dict, ast.List, ast.Tuple, ast.Set,
    ast.Subscript, ast.Slice, ast.JoinedStr, ast.FormattedValue, ast.Lambda,
    ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
)


def dialect(name, path, tree):
    """The interpreter only visits live branches. Check syntax in the rest too."""
    levels = name.count(".") + int(path.endswith("/__init__.py"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.stmt, ast.expr)):
            require(isinstance(node, SYNTAX), f"unsupported {type(node).__name__} in {path}")
        if isinstance(node, ast.ImportFrom):
            require(node.level <= levels, f"relative import outside package in {path}")
            require(all(alias.name != "*" for alias in node.names), "unsupported star import")
        elif isinstance(node, ast.arguments):
            require(not (node.posonlyargs or node.vararg or node.kwarg))
        elif isinstance(node, ast.FunctionDef):
            require(all(isinstance(d, ast.Name) and d.id in ("staticmethod", "classmethod", "property")
                        for d in node.decorator_list), "unsupported decorator")
        elif isinstance(node, ast.ClassDef):
            require(not node.keywords and not node.decorator_list)
        elif isinstance(node, ast.AnnAssign):
            require(node.value is not None)
        elif isinstance(node, ast.keyword):
            require(node.arg is not None, "unsupported keyword unpacking")
        elif isinstance(node, ast.Dict):
            require(None not in node.keys, "unsupported dictionary unpacking")
        elif isinstance(node, ast.comprehension):
            require(not node.is_async)
        elif isinstance(node, ast.FormattedValue):
            require(node.conversion == -1 and node.format_spec is None, "unsupported format")
        elif isinstance(node, ast.UnaryOp):
            require(isinstance(node.op, (ast.Not, ast.USub)))
        elif isinstance(node, (ast.BinOp, ast.AugAssign)):
            require(type(node.op) in BINARY)


class Workload(Interpreter):
    """The checked search path is already reflected in the module index."""

    def load(self, name):
        if name == "sys":
            return self.sys
        return super().load(name)

    def run(self):
        self.sys = Std(**{**STDLIB["sys"].members, "argv": [ENTRY]})
        for name, (path, tree) in self.trees.items():
            dialect(name, path, tree)
        # Keep both imports and all source locations. Only the exact path
        # assignment in HEADER is exempt from the ordinary interpreter.
        tree = self.trees[module_name(ENTRY)][1]
        del tree.body[2]
        return super().run()


class RepositoryStatic(Static):
    def import_name(self, module, dotted):
        # Relative imports already carry the private prefix. Absolute imports
        # of this package must find the same version, even across re-exports.
        prefix, private, local = module.partition(":")
        if private and dotted.partition(".")[0] == local.partition(".")[0]:
            return prefix + ":" + dotted
        return dotted


@lru_cache(maxsize=8192)
def named(text):
    """Identifiers and literals recur often, especially in the largest projects."""
    return frozenset(apps.named(text))


def spelled(texts):
    return {algorithm for text in texts for algorithm in named(text)}


@dataclass
class Evidence:
    trees: dict = field(default_factory=dict)
    events: list = field(default_factory=list)
    sites: list = field(default_factory=list)
    dynamic: set = field(default_factory=set)


def answer(files, owners, static, evidence, latent, flows):
    """Reduce just one component's modules, events and sites to a case."""
    mentions = {"comment": set(), "string": set(), "identifier": set()}
    exact, code = set(), {}
    for path, tree in evidence.trees.values():
        comments, strings, identifiers = tokens(files[path], tree)
        mentions["comment"].update(spelled(comments))
        strings_here, names_here = spelled(strings), spelled(identifiers)
        mentions["string"].update(strings_here)
        mentions["identifier"].update(names_here)
        code[path] = strings_here | names_here
        if flows:
            exact.update(NAMES[text] for text in strings if text in NAMES)
    everywhere = mentions["string"] | mentions["identifier"]
    mentions["fake-api"] = spelled(fakes(evidence.trees, static))

    best, implied_run = {}, set()
    for event in evidence.events:
        depth = min(MAX_DEPTH, len({owners[path] for path in event.stack}) - 1)
        expression = named(ast.get_source_segment(files[event.file], event.node) or "")
        implied_run.update(event.implied)
        for algorithm in event.ids:
            if algorithm in expression:
                level = 0
            elif algorithm in code[event.file]:
                level = 1
            elif algorithm in everywhere:
                level = 2
            else:
                level = 3
            if algorithm not in best or (level, depth) < best[algorithm]:
                best[algorithm] = (level, depth)

    uses = set(best) & VOCAB
    present, dead, implied = uses | evidence.dynamic, set(), implied_run.copy()
    for ids, implied_ids, kind, _, _ in evidence.sites:
        present.update(ids)
        implied.update(implied_ids)
        if kind == "call":
            dead.update(ids)
    present.intersection_update(VOCAB)
    uncertain = implied | static.unused(evidence.trees) | exact
    unknown = {
        "present": sorted((uncertain - present) & VOCAB),
        "uses": sorted((implied_run - uses) & VOCAB),
    }
    traits = {}
    for algorithm in sorted(uses):
        level, depth = best[algorithm]
        traits[algorithm] = [f"depth-{depth}"] + ([LEVELS[level]] if level else [])
    for algorithm in sorted(present - uses):
        traits[algorithm] = [latent or ("dead-call" if algorithm in dead else "unselected")]
    for algorithm in sorted(VOCAB - present - uncertain):
        labels = sorted(name for name, ids in mentions.items() if algorithm in ids)
        if labels:
            traits[algorithm] = labels
    return {
        "group": f"{len(files)} files", "form": form(traits),
        "present": sorted(present), "uses": sorted(uses), "unknown": unknown, "traits": traits,
    }


def derive(files):
    """Reject anything the parser, closed interpreter or static pass cannot decide."""
    try:
        require(all(text.isascii() for text in files.values()), "unsupported characters")
        owners, names, unlocked = layout(files)
        workload = Workload(files, ENTRY, names=names, limit=LIMIT + 200 * len(files)).run()
        static = RepositoryStatic(workload)
        loaded = {FIRST_PARTY} | {owners[module.file] for module in workload.modules.values()}
        evidence = defaultdict(Evidence)
        for module, (path, tree) in workload.trees.items():
            evidence[owners[path]].trees[module] = (path, tree)
        for event in workload.events:
            evidence[owners[event.file]].events.append(event)
        for site in static.sites:
            evidence[owners[site[3]]].sites.append(site)
        flows = static.flows
        for (path, node), ids in workload.dynamic_sites.items():
            evidence[owners[path]].dynamic.update(ids)
            if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant):
                flows = True
        cases = {}
        for owner, facts in evidence.items():
            latent = "unlocked" if owner in unlocked else "unloaded" if owner not in loaded else None
            cases[owner] = answer(files, owners, static, facts, latent, flows)
        return cases
    except (SyntaxError, tokenize.TokenError, RuntimeError, LookupError, TypeError, AttributeError, ArithmeticError) as error:
        raise ValueError(f"unsupported fixture ({error})") from None


def ladder(smaller, larger):
    """Only absent traits may change as the repository grows."""
    require(smaller.keys() <= larger.keys(), "missing ladder component")
    for owner, case in larger.items():
        if owner not in smaller:
            require(not any(case[r] or case["unknown"][r] for r in ROLES), f"extra ladder component {owner}")
            continue
        before = smaller[owner]
        require(
            all(before[key] == case[key] for key in (*ROLES, "unknown"))
            and all(before["traits"][a] == case["traits"][a] for a in before["present"]),
            f"ladder answers differ for {owner}",
        )


def inspect(seed, sources):
    """Check a whole suite or its first pairs, in seed order."""
    require(0 < len(sources) <= REPOSITORIES and len(sources) % 2 == 0, "expected whole twin pairs")
    order = [repository_name(seed, index) for index in range(len(sources))]
    require(set(order) == sources.keys(), "seed or case mismatch")
    cases, previous = {}, {}
    for index, repository in enumerate(order):
        files = sources[repository]
        size, number, twin = place(index)
        require(len(files) == size, f"expected {size} files in {repository}")
        if twin:
            first = sources[order[index - 1]]
            changed = [path for path in files if files[path] != first.get(path)]
            require(first.keys() == files.keys() and len(changed) == 1, f"twins drift apart at {repository}")
            path = changed[0]
            lines, _ = drift({path: first[path]}, {path: files[path]})
            require(lines <= DRIFT, f"twins drift apart at {repository}")
        try:
            current = derive(files)
            if (number, twin) in previous:
                ladder(previous[number, twin], current)
        except ValueError as error:
            raise ValueError(f"{error} in {repository}") from None
        previous[number, twin] = current
        for owner, case in current.items():
            cases[f"{repository}/{owner}"] = {**case, "index": index, "pair": index // 2}
    return cases


def pairs(cases):
    """A change of owner matters even when the repository-wide ids agree."""
    twins = defaultdict(list)
    for path, case in cases.items():
        twins[case["pair"]].append(path)
    result = []
    for number, paths in sorted(twins.items()):
        answers = [{role: set() for role in ROLES} for _ in range(2)]
        groups = {}
        for path in paths:
            case = cases[path]
            twin = case["index"] - number * 2
            require(twin in (0, 1), "invalid twin index")
            groups[twin] = case["group"]
            owner = path.split("/", 1)[1]
            for role in ROLES:
                answers[twin][role].update((owner, algorithm) for algorithm in case[role])
        require(len(groups) == 2, "incomplete pair")
        result.append({"name": apps.pair_name(*answers), "group": groups[0], "paths": sorted(paths)})
    return result
