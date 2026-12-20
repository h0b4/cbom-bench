"""Derive every project's case from its bytes alone. Never execute a fixture.

``uses`` comes from interpreting the entry point (``evaluate``). ``present``
adds a static pass over every module, dead code included: each name or
attribute chain that an import binds to the library model is a reference, and
a by-name constructor with a string literal names its algorithm on the spot.

The static pass is sound only inside a closed language, which it enforces. A
name an import binds is never rebound. A library module is used only by
attribute or as the first argument of an executed ``getattr``. A by-name
constructor is only ever called directly or wrapped by ``partial`` with a
literal name, and a call of it that is never executed must carry a literal.
Anything else is rejected, so an algorithm cannot hide in code nobody runs.
Negative answers hold inside this language and this library model only.
"""

import ast
import difflib
import io
import tokenize

from ... import apps
from . import ENTRY, ID, VOCABULARY
from .evaluate import STDLIB, Interpreter, Unsupported, module_name, require
from .model import LIBRARIES, NAMES, OPAQUE, PLAIN, TABLE, Spec

DRIFT = 24  # changed lines a twin may differ by


def tokens(text, tree=None):
    """Comments, string literals and identifiers of one module."""
    if tree is None:
        tree = ast.parse(text)
    comments = [
        token.string
        for token in tokenize.generate_tokens(io.StringIO(text).readline)
        if token.type == tokenize.COMMENT
    ]
    strings, identifiers = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value
            strings.append(value if isinstance(value, str) else value.decode("ascii", "ignore"))
        elif isinstance(node, ast.Name):
            identifiers.append(node.id)
        elif isinstance(node, ast.Attribute):
            identifiers.append(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            identifiers.append(node.name)
        elif isinstance(node, ast.arg):
            identifiers.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            identifiers.append(node.arg)
        elif isinstance(node, ast.alias):
            identifiers += node.name.split(".") + ([node.asname] if node.asname else [])
        elif isinstance(node, ast.ImportFrom) and node.module:
            identifiers += node.module.split(".")
    return comments, strings, identifiers


def spelled(texts):
    return set().union(*(apps.named(text) for text in texts)) if texts else set()


class Static:
    """Resolve import-bound names in every module without running anything."""

    def __init__(self, interpreter):
        self.trees = interpreter.trees
        self.roots = interpreter.roots
        self.executed = interpreter.executed
        self.bindings = {name: self.bind(name) for name in self.trees}
        self.used, self.sites, self.libraries, self.flows = set(), [], set(), False
        for name in self.trees:
            self.scan(name)

    def absolute(self, name, node):
        if not node.level:
            return node.module
        path = self.trees[name][0]
        package = name if path.endswith("__init__.py") else name.rpartition(".")[0]
        parts = package.split(".") if package else []
        parts = parts[: len(parts) - (node.level - 1)]
        return ".".join(parts + ([node.module] if node.module else []))

    def import_name(self, module, dotted):
        """By default all files share the same import roots."""
        return dotted

    def target(self, dotted):
        if dotted.split(".")[0] in self.roots:
            require(dotted in self.trees, f"import resolves nowhere {dotted}")
            return ("module", dotted)
        if dotted in TABLE:
            return ("api", TABLE[dotted])
        require(dotted in STDLIB, f"unsupported import {dotted}")
        return ("std",)

    def bind(self, name):
        tree = self.trees[name][1]
        found, other = {}, set()

        def add(key, value):
            require(found.setdefault(key, value) == value, f"name imported twice {key}")

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    dotted = self.import_name(name, alias.name)
                    if alias.asname:
                        add(alias.asname, self.target(dotted))
                    else:
                        self.target(dotted)
                        add(alias.name.split(".")[0], self.target(dotted.split(".")[0]))
            elif isinstance(node, ast.ImportFrom):
                source = self.import_name(name, self.absolute(name, node))
                for alias in node.names:
                    if source and f"{source}.{alias.name}" in self.trees:
                        value = ("module", f"{source}.{alias.name}")
                    elif not source:
                        value = self.target(alias.name)
                    else:
                        kind = self.target(source)
                        if kind[0] == "module":
                            value = ("member", source, alias.name)
                        elif kind[0] == "api":
                            value = ("api", self.member(kind[1], alias.name))
                        else:
                            value = kind
                    add(alias.asname or alias.name, value)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                other.add(node.id)
            elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                other.add(node.name)
            elif isinstance(node, ast.arg):
                other.add(node.arg)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                other.add(node.name)
        require(not other & set(found), f"imported name rebound in {name}")
        return found

    def member(self, spec, attribute):
        if spec is OPAQUE or spec is PLAIN or spec.kind != "ns":
            return PLAIN
        require(attribute in spec.members, f"unsupported library attribute {spec.path}.{attribute}")
        return spec.members[attribute]

    def follow(self, value):
        """A binding to its library entry, or None for something the project defines."""
        seen = set()
        while value is not None and value[0] == "member":
            _, module, name = value
            require(value not in seen, f"circular import binding {module}.{name}")
            seen.add(value)
            self.used.add((module, name))
            value = self.bindings[module].get(name)
        return value

    def resolve(self, node, module):
        if isinstance(node, ast.Name):
            value = self.bindings[module].get(node.id)
            if value is not None:
                self.used.add((module, node.id))
            return self.follow(value)
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value, module)
            if base is None or base[0] == "std":
                return None
            if base[0] == "api":
                return ("api", self.member(base[1], node.attr))
            inner = base[1]
            if node.attr in self.bindings[inner]:
                self.used.add((inner, node.attr))
                return self.follow(self.bindings[inner][node.attr])
            return ("module", f"{inner}.{node.attr}") if f"{inner}.{node.attr}" in self.trees else None
        return None

    def literal(self, spec, call, shift=0):
        """The algorithm a by-name call names on the spot, or None when it flows in."""
        position, keyword = spec.name
        given = next((k.value for k in call.keywords if k.arg == keyword), None)
        if given is None and len(call.args) > position + shift:
            given = call.args[position + shift]
        if isinstance(given, ast.Constant) and isinstance(given.value, str):
            require(given.value in NAMES, f"algorithm name outside the model {given.value!r}")
            return {NAMES[given.value]}, False
        return set(), given is None

    def scan(self, module):
        path, tree = self.trees[module]
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(node.ctx, ast.Load):
                continue
            found = self.resolve(node, module)
            if found is None or found[0] != "api":
                continue
            spec, parent = found[1], parents.get(node)
            self.libraries.add(spec.path.split(".")[0] if isinstance(spec, Spec) and spec.path else None)
            if isinstance(parent, ast.Attribute) and parent.value is node:
                if spec is OPAQUE or spec is PLAIN or spec.kind == "ns":
                    if spec.ids and spec.kind == "ns":
                        self.sites.append((set(spec.ids), (), self.argument(node, parents), path, node))
                    continue
            if spec is OPAQUE or spec is PLAIN or spec.kind == "value":
                continue
            callee = isinstance(parent, ast.Call) and parent.func is node
            argument = isinstance(parent, ast.Call) and parent.args and parent.args[0] is node
            if spec.kind == "ns":
                if spec.ids:
                    self.sites.append((set(spec.ids), (), self.argument(node, parents), path, node))
                    continue
                dynamic = (
                    argument
                    and isinstance(parent.func, ast.Name)
                    and parent.func.id == "getattr"
                    and id(parent) in self.executed
                )
                require(dynamic, f"library module used as a value in {path}")
                continue
            ids = set(spec.ids)
            if spec.kind == "op" and spec.name:
                wrapped = argument and getattr(parent.func, "attr", getattr(parent.func, "id", "")) == "partial"
                require(callee or wrapped, f"by-name constructor used as a value in {path}")
                named, missing = self.literal(spec, parent, shift=1 if wrapped else 0)
                require(not wrapped or named, f"partial of a by-name constructor without a literal in {path}")
                require(not missing, f"by-name constructor without a name in {path}")
                if not named:
                    position, keyword = spec.name
                    given = next((k.value for k in parent.keywords if k.arg == keyword), None)
                    if given is None:
                        given = parent.args[position]
                    static = self.resolve(given, module) if isinstance(given, (ast.Name, ast.Attribute)) else None
                    # A constructor handed over by reference names itself. Anything else is a name that flows in.
                    self.flows = self.flows or not (static and static[0] == "api" and static[1].ids)
                    require(
                        id(parent) in self.executed or (static and static[0] == "api" and static[1].ids),
                        f"undecidable call in {path} line {node.lineno}",
                    )
                ids |= named
            kind = "executed" if callee and id(parent) in self.executed else "call"
            if not callee:
                kind = self.argument(node, parents)
            self.sites.append((ids, spec.implied, kind, path, node))

    def argument(self, node, parents):
        """A reference is part of a dead call when a call around it never ran."""
        kind = "reference"
        while node in parents and not isinstance(parents[node], ast.stmt):
            node = parents[node]
            if isinstance(node, ast.Call):
                kind = "executed" if id(node) in self.executed else "call"
                if kind == "call":
                    break
        return kind

    def unused(self, modules=None):
        """Ids that an import binds and no code refers to."""
        found = set()
        for module in self.bindings if modules is None else modules:
            for name, value in self.bindings[module].items():
                if (module, name) not in self.used and value[0] == "api":
                    spec = value[1]
                    if isinstance(spec, Spec) and spec.kind in ("op", "desc", "ns", "const"):
                        found |= set(spec.ids)
                        if spec.kind == "ns" and spec.path:
                            found |= apps.named(spec.path.split(".")[-1]) & set(VOCABULARY)
        return found


def fakes(trees, static):
    """Texts in which a project's own look-alike is declared or called."""
    texts = []
    for module, (path, tree) in trees.items():
        texts += module.split(".")
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                texts.append(node.name)
            elif isinstance(node, ast.Call):
                target = static.resolve(node.func, module)
                if target is not None and target[0] == "api":
                    continue
                for value in (*node.args, *(keyword.value for keyword in node.keywords)):
                    if (
                        isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                        and len(value.value) <= 24
                        and not any(character.isspace() for character in value.value)
                        and len(apps.named(value.value)) == 1
                    ):
                        texts.append(value.value)
    return texts


def derive(files):
    """One project's case, without its place among the others."""
    require(all(text.isascii() for text in files.values()), "unsupported characters")
    interpreter = Interpreter(files, ENTRY).run()
    static = Static(interpreter)
    vocabulary = set(VOCABULARY)
    uses = set().union(*(event.ids for event in interpreter.events)) & vocabulary
    literal = set().union(*(site[0] for site in static.sites)) if static.sites else set()
    present = (uses | literal | interpreter.dynamic) & vocabulary
    implied_run = set().union(*(event.implied for event in interpreter.events))
    implied_all = implied_run.union(*(set(site[1]) for site in static.sites))
    unknown = {
        "present": sorted(((implied_all | static.unused()) - present) & vocabulary),
        "uses": sorted((implied_run - uses) & vocabulary),
    }

    parts = {path: tokens(text) for path, text in files.items()}
    if static.flows or interpreter.dynamic:
        # Some by-name call takes its name from elsewhere. A string that is exactly a
        # name the API accepts may be one it could be given, and nothing here decides.
        exact = {NAMES[text] for _, strings, _ in parts.values() for text in strings if text in NAMES}
        unknown["present"] = sorted(set(unknown["present"]) | (exact - present) & vocabulary)
    code = {path: spelled(strings + identifiers) for path, (_, strings, identifiers) in parts.items()}
    everywhere = set().union(*code.values())
    traits = {}
    for algorithm in sorted(uses):
        evidence = []
        for event in interpreter.events:
            if algorithm not in event.ids:
                continue
            text = ast.get_source_segment(files[event.file], event.node) or ""
            if apps.spells(text, algorithm):
                level = None
            elif algorithm in code[event.file]:
                level = "flow"
            else:
                level = "flow-cross-file" if algorithm in everywhere else "constructed"
            if event.file == ENTRY:
                place = "direct"
            else:
                place = "chain" if len(set(event.stack)) >= 3 else "cross-file"
            evidence.append((place, level))
        traits[algorithm] = apps.easiest(evidence)
    for algorithm in sorted(present - uses):
        dead = any(algorithm in site[0] and site[2] == "call" for site in static.sites)
        traits[algorithm] = ["dead-call" if dead else "unselected"]
    mentions = {
        "comment": spelled([c for comments, _, _ in parts.values() for c in comments]),
        "string": spelled([s for _, strings, _ in parts.values() for s in strings]),
        "identifier": spelled([i for _, _, identifiers in parts.values() for i in identifiers]),
        "fake-api": spelled(fakes(interpreter.trees, static)),
    }
    for algorithm in sorted(vocabulary - present - set(unknown["present"])):
        held = sorted(name for name, found in mentions.items() if algorithm in found)
        if held:
            traits[algorithm] = held
    libraries = sorted({LIBRARIES[root] for root in static.libraries if root in LIBRARIES})
    for bindings in static.bindings.values():
        for value in bindings.values():
            if value[0] == "api" and isinstance(value[1], Spec) and value[1].path:
                libraries.append(LIBRARIES[value[1].path.split(".")[0]])
    return {
        "group": "+".join(sorted(set(libraries))) or "none",
        "form": apps.form(traits),
        "present": sorted(present),
        "uses": sorted(uses),
        "unknown": unknown,
        "traits": traits,
    }


def drift(first, second):
    """How many lines differ between twins, and how many files only one has."""
    only = set(first) ^ set(second)
    changed = 0
    for path in set(first) & set(second):
        diff = difflib.unified_diff(first[path].splitlines(), second[path].splitlines(), n=0, lineterm="")
        changed += sum(
            line[:1] in "+-" and not line.startswith(("+++", "---")) for line in diff
        )
    return changed, len(only)


def inspect(seed, sources):
    names = {apps.project_name(ID, seed, index): index for index in range(len(sources))}
    require(set(names) == set(sources) and len(sources) % 2 == 0, "seed or case mismatch")
    cases = {}
    for project, files in sources.items():
        try:
            case = derive(files)
        except (Unsupported, SyntaxError, RecursionError) as error:
            raise ValueError(f"{error} in {project}") from None
        except (KeyError, TypeError, AttributeError, IndexError) as error:
            # Whatever the interpreter cannot follow is outside the language.
            raise ValueError(f"unsupported fixture ({type(error).__name__}) in {project}") from None
        cases[project] = {**case, "index": names[project], "pair": names[project] // 2}
    order = sorted(names, key=names.get)
    for first, second in zip(order[::2], order[1::2]):
        changed, only = drift(sources[first], sources[second])
        require(0 < changed + only and changed <= DRIFT and only <= 2, f"twins drift apart {first} {second}")
    return cases


pairs = apps.pairs
