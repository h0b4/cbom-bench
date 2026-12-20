"""Interpret one project in a closed subset of Python. Never execute a fixture.

The interpreter walks the syntax tree with real values for strings, numbers
and containers, its own objects for functions, classes and modules, and the
library model for cryptography. A cryptographic call returns an opaque value.
A program whose control flow would depend on such a value, or that steps
outside the subset, is rejected. The environment is empty, the clock is zero
and random bytes are zero bytes, so one evaluation is the only evaluation.
"""

import ast
import base64
import binascii
import json
import os.path
import string
import struct
import zlib

from .model import NAMES, OPAQUE, PLAIN, TABLE

LIMIT = 200_000


class Unsupported(ValueError):
    pass


def require(condition, message="unsupported fixture syntax"):
    if not condition:
        raise Unsupported(message)


class Opaque:
    """A value the model does not compute, such as a digest or a logger."""

    def __repr__(self):
        return "<opaque>"


OPAQUE_VALUE = Opaque()


class Descriptor:
    def __init__(self, ids):
        self.ids = frozenset(ids)


class Key(Descriptor):
    """A private or public key. Its operations invoke the key's algorithm."""


class Api:
    def __init__(self, spec):
        self.spec = spec


class Module:
    def __init__(self, name, file):
        self.name, self.file, self.env = name, file, {}


class Function:
    def __init__(self, node, module, scopes, defaults, name):
        self.node, self.module, self.scopes = node, module, scopes
        self.defaults, self.name = defaults, name
        self.defining_class = None


class Bound:
    def __init__(self, function, receiver):
        self.function, self.receiver = function, receiver


class Class:
    def __init__(self, name, bases, attrs):
        self.name, self.bases, self.attrs = name, bases, attrs

    def find(self, name):
        for cls in (self, *self.bases):
            found = cls.attrs.get(name) if cls is self else cls.find(name)
            if found is not None:
                return found
        return None


class Instance:
    def __init__(self, cls):
        self.cls, self.attrs = cls, {}


class Wrapped:
    """staticmethod, classmethod or property around a function."""

    def __init__(self, kind, function):
        self.kind, self.function = kind, function


class Partial:
    def __init__(self, function, args, kwargs):
        self.function, self.args, self.kwargs = function, args, kwargs


class Environ:
    """An empty process environment."""

    def get(self, key, default=None):
        return default


class Std:
    """A standard-library module reduced to a fixed set of pure names."""

    def __init__(self, **members):
        self.members = members


class Special:
    """A builtin the interpreter implements itself."""

    def __init__(self, name):
        self.name = name


SPECIAL = {
    name: Special(name)
    for name in ("print", "getattr", "hasattr", "isinstance", "callable", "super", "partial", "reduce", "error")
}


class Event:
    def __init__(self, ids, implied, file, node, stack):
        self.ids, self.implied, self.file, self.node, self.stack = ids, implied, file, node, stack


class _Return(Exception):
    def __init__(self, value):
        self.value = value


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


def _zeros(count=32):
    return bytes(count)


# Standard-library modules a fixture may import, each as a fixed set of pure names.
STDLIB = {
    "os": Std(
        environ=Environ(),
        getenv=lambda key, default=None: default,
        urandom=_zeros,
        path=Std(**{name: getattr(os.path, name) for name in ("join", "basename", "splitext", "dirname")}),
        sep="/",
    ),
    "secrets": Std(
        token_bytes=_zeros,
        token_hex=lambda count=32: "00" * count,
        compare_digest=lambda a, b: OPAQUE_VALUE,
    ),
    "time": Std(time=lambda: 0.0, monotonic=lambda: 0.0),
    "sys": Std(argv=["app.py"], maxsize=2**63 - 1),
    "json": Std(dumps=json.dumps, loads=json.loads),
    "base64": Std(**{
        name: getattr(base64, name)
        for name in ("b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode", "b16encode")
    }),
    "binascii": Std(hexlify=binascii.hexlify, unhexlify=binascii.unhexlify, crc32=binascii.crc32),
    "zlib": Std(crc32=zlib.crc32, adler32=zlib.adler32),
    "struct": Std(pack=struct.pack, unpack=struct.unpack),
    "string": Std(ascii_letters=string.ascii_letters, digits=string.digits, hexdigits=string.hexdigits),
    "functools": Std(partial=SPECIAL["partial"], reduce=SPECIAL["reduce"]),
    "logging": OPAQUE_VALUE,
    "typing": OPAQUE_VALUE,
}
PURE = {
    value
    for module in STDLIB.values() if isinstance(module, Std)
    for member in module.members.values()
    for value in (member.members.values() if isinstance(member, Std) else [member])
    if callable(value)
}
BUILTINS = {
    name: __builtins__[name] if isinstance(__builtins__, dict) else getattr(__builtins__, name)
    for name in (
        "len", "str", "int", "float", "bool", "bytes", "bytearray", "list", "dict", "tuple",
        "set", "frozenset", "range", "enumerate", "zip", "sorted", "reversed", "min", "max",
        "sum", "any", "all", "abs", "repr", "ord", "chr", "hex", "divmod", "round", "map",
        "filter", "format",
    )
}
ERRORS = ("Exception", "ValueError", "KeyError", "TypeError", "RuntimeError", "LookupError", "NotImplementedError")
PLAIN_TYPES = (str, bytes, bytearray, int, float, bool, list, dict, tuple, set, frozenset, type(None), range)
BINARY = {
    ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b, ast.Div: lambda a, b: a / b,
    ast.LShift: lambda a, b: a << b, ast.RShift: lambda a, b: a >> b, ast.Pow: lambda a, b: a ** b,
    ast.BitAnd: lambda a, b: a & b, ast.BitOr: lambda a, b: a | b, ast.BitXor: lambda a, b: a ^ b,
}
COMPARE = {
    ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.Lt: lambda a, b: a < b,
    ast.LtE: lambda a, b: a <= b, ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
    ast.Is: lambda a, b: a is b, ast.IsNot: lambda a, b: a is not b,
}


def module_name(path):
    require(path.endswith(".py"), f"unexpected path {path}")
    parts = path[:-3].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    require(parts and all(part.isidentifier() for part in parts), f"unexpected path {path}")
    return ".".join(parts)


def opaque_inside(value, depth=0):
    if isinstance(value, (Opaque, Descriptor, Api)):
        return True
    if depth < 4 and isinstance(value, (list, tuple, set, frozenset)):
        return any(opaque_inside(item, depth + 1) for item in value)
    if depth < 4 and isinstance(value, dict):
        return any(opaque_inside(item, depth + 1) for item in (*value, *value.values()))
    return False


def ids_of(value, depth=0):
    """The ids of every descriptor or id-bearing library object inside a value."""
    if isinstance(value, Descriptor):
        return set(value.ids)
    if isinstance(value, Api):
        return set(value.spec.ids) if value.spec.kind in ("op", "desc", "const", "ns") else set()
    if isinstance(value, Partial):
        return ids_of(value.function) | ids_of(value.args) | ids_of(list(value.kwargs.values()))
    if depth < 4 and isinstance(value, (list, tuple)):
        return set().union(*(ids_of(item, depth + 1) for item in value))
    return set()


class Interpreter:
    def __init__(self, files, entry, *, names=None, limit=LIMIT):
        require(entry in files, "missing entry point")
        self.trees = {}
        for path, text in files.items():
            tree = ast.parse(text)
            compile(tree, path, "exec")
            name = module_name(path) if names is None else names[path]
            self.trees[name] = (path, tree)
        self.roots = {name.partition(".")[0] for name in self.trees}
        self.limit = limit
        self.entry = entry
        self.modules, self.loading = {}, []
        self.events, self.executed, self.dynamic = [], set(), set()
        self.dynamic_sites = {}
        self.stack, self.steps = [], 0
        self.frame = None

    # Modules and imports.

    def run(self):
        path, tree = self.trees[module_name(self.entry)]
        module = Module("__main__", path)
        self.execute_module(module, tree)
        return self

    def execute_module(self, module, tree):
        module.env["__name__"] = module.name
        self.loading.append(module.file)
        self.stack.append(module.file)
        try:
            self.block(tree.body, module, [])
        finally:
            self.stack.pop()
            self.loading.pop()

    def project(self, name):
        if name not in self.modules:
            path, tree = self.trees[name]
            require(path not in self.loading and path != self.entry, f"circular import {name}")
            module = self.modules[name] = Module(name, path)
            self.execute_module(module, tree)
        return self.modules[name]

    def load(self, name):
        """A project module wins over a library of the same name, as it does at run time."""
        root = name.split(".")[0]
        if root in self.roots:
            require(name in self.trees, f"import resolves nowhere {name}")
            for cut in range(1, name.count(".") + 1):
                parent = ".".join(name.split(".")[:cut])
                if parent in self.trees:
                    self.project(parent)
            return self.project(name)
        if name in TABLE:
            return Api(TABLE[name])
        require(name in STDLIB, f"unsupported import {name}")
        return STDLIB[name]

    def absolute(self, module, node):
        if not node.level:
            return node.module
        package = module.name if module.file.endswith("__init__.py") else module.name.rpartition(".")[0]
        if module.name == "__main__":
            package = ""
        parts = package.split(".") if package else []
        require(node.level - 1 <= len(parts), "relative import beyond the project")
        parts = parts[: len(parts) - (node.level - 1)]
        return ".".join(parts + ([node.module] if node.module else []))

    def import_(self, node, module, scopes):
        for alias in node.names:
            if isinstance(node, ast.Import):
                value = self.load(alias.name)
                if alias.asname is None and "." in alias.name:
                    value = self.load(alias.name.split(".")[0])
                self.bind(alias.asname or alias.name.split(".")[0], value, module, scopes)
                continue
            source = self.absolute(module, node)
            require(alias.name != "*", "unsupported star import")
            if source and f"{source}.{alias.name}" in self.trees:
                value = self.load(f"{source}.{alias.name}")
            elif not source:
                value = self.load(alias.name)
            else:
                value = self.attribute(self.load(source), alias.name)
            self.bind(alias.asname or alias.name, value, module, scopes)

    # Names.

    def bind(self, name, value, module, scopes):
        (scopes[0] if scopes else module.env)[name] = value

    def lookup(self, name, module, scopes):
        for scope in scopes:
            if name in scope:
                return scope[name]
        if name in module.env:
            return module.env[name]
        if name in BUILTINS:
            return BUILTINS[name]
        if name in SPECIAL and name not in ("partial", "reduce", "error"):
            return SPECIAL[name]
        if name in ERRORS:
            return SPECIAL["error"]
        raise Unsupported(f"unresolved name {name}")

    # Statements.

    def block(self, body, module, scopes):
        for statement in body:
            self.statement(statement, module, scopes)

    def statement(self, node, module, scopes):
        self.steps += 1
        require(self.steps < self.limit, "evaluation does not terminate")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            self.import_(node, module, scopes)
        elif isinstance(node, ast.Assign):
            value = self.eval(node.value, module, scopes)
            for target in node.targets:
                self.assign(target, value, module, scopes)
        elif isinstance(node, ast.AnnAssign):
            require(node.value is not None)
            self.assign(node.target, self.eval(node.value, module, scopes), module, scopes)
        elif isinstance(node, ast.AugAssign):
            read = ast.copy_location(
                {
                    ast.Name: lambda t: ast.Name(t.id, ast.Load()),
                    ast.Attribute: lambda t: ast.Attribute(t.value, t.attr, ast.Load()),
                    ast.Subscript: lambda t: ast.Subscript(t.value, t.slice, ast.Load()),
                }[type(node.target)](node.target),
                node.target,
            )
            value = self.binary(node.op, self.eval(read, module, scopes), self.eval(node.value, module, scopes))
            self.assign(node.target, value, module, scopes)
        elif isinstance(node, ast.Expr):
            self.eval(node.value, module, scopes)
        elif isinstance(node, ast.FunctionDef):
            self.bind(node.name, self.define(node, module, scopes), module, scopes)
        elif isinstance(node, ast.ClassDef):
            self.bind(node.name, self.define_class(node, module, scopes), module, scopes)
        elif isinstance(node, ast.Return):
            raise _Return(None if node.value is None else self.eval(node.value, module, scopes))
        elif isinstance(node, ast.If):
            branch = node.body if self.truth(self.eval(node.test, module, scopes)) else node.orelse
            self.block(branch, module, scopes)
        elif isinstance(node, ast.For):
            iterable = self.eval(node.iter, module, scopes)
            # iterate takes a snapshot. Only admit immutable sequences for
            # loop-else so mutation or lazy iteration cannot change exhaustion.
            require(not node.orelse or isinstance(iterable, (range, str, bytes, tuple)))
            for item in self.iterate(iterable):
                self.assign(node.target, item, module, scopes)
                try:
                    self.block(node.body, module, scopes)
                except _Break:
                    break
                except _Continue:
                    continue
            else:
                self.block(node.orelse, module, scopes)
        elif isinstance(node, ast.While):
            while self.truth(self.eval(node.test, module, scopes)):
                self.steps += 1
                require(self.steps < self.limit, "evaluation does not terminate")
                try:
                    self.block(node.body, module, scopes)
                except _Break:
                    break
                except _Continue:
                    continue
            else:
                self.block(node.orelse, module, scopes)
        elif isinstance(node, ast.Try):
            # Nothing here can raise, so a handler never runs. It stays live code.
            self.block(node.body, module, scopes)
            self.block(node.orelse, module, scopes)
            self.block(node.finalbody, module, scopes)
        elif isinstance(node, ast.Break):
            raise _Break()
        elif isinstance(node, ast.Continue):
            raise _Continue()
        elif isinstance(node, ast.Assert):
            require(self.truth(self.eval(node.test, module, scopes)), "fixture assertion fails")
        elif isinstance(node, ast.Raise):
            raise Unsupported("fixture raises")
        else:
            require(isinstance(node, ast.Pass), f"unsupported statement {type(node).__name__}")

    def assign(self, target, value, module, scopes):
        if isinstance(target, ast.Name):
            self.bind(target.id, value, module, scopes)
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = list(self.iterate(value))
            require(len(items) == len(target.elts), "unpacking mismatch")
            for element, item in zip(target.elts, items):
                self.assign(element, item, module, scopes)
        elif isinstance(target, ast.Attribute):
            owner = self.eval(target.value, module, scopes)
            require(isinstance(owner, (Instance, Class)), "unsupported attribute assignment")
            owner.attrs[target.attr] = value
        else:
            require(isinstance(target, ast.Subscript))
            owner = self.eval(target.value, module, scopes)
            require(isinstance(owner, (dict, list)), "unsupported item assignment")
            owner[self.eval(target.slice, module, scopes)] = value

    def define(self, node, module, scopes):
        arguments = node.args
        require(not (arguments.posonlyargs or arguments.vararg or arguments.kwarg))
        defaults = [self.eval(default, module, scopes) for default in arguments.defaults]
        keyword = {
            argument.arg: self.eval(default, module, scopes)
            for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults)
            if default is not None
        }
        function = Function(node, module, scopes, (defaults, keyword), getattr(node, "name", "<lambda>"))
        for decorator in reversed(getattr(node, "decorator_list", [])):
            require(
                isinstance(decorator, ast.Name)
                and decorator.id in ("staticmethod", "classmethod", "property"),
                "unsupported decorator",
            )
            function = Wrapped(decorator.id, function)
        return function

    def define_class(self, node, module, scopes):
        require(not node.keywords and not node.decorator_list)
        bases = [self.eval(base, module, scopes) for base in node.bases]
        require(all(isinstance(base, Class) for base in bases), "unsupported base class")
        body = {}
        self.block(node.body, module, [body, *scopes])
        cls = Class(node.name, bases, body)
        for value in body.values():
            # A method does not see the names of the class body it sits in.
            function = value.function if isinstance(value, Wrapped) else value
            if isinstance(function, Function) and function.scopes and function.scopes[0] is body:
                function.scopes = scopes
                if function.node in node.body and not function.node.decorator_list:
                    function.defining_class = cls
        return cls

    # Expressions.

    def truth(self, value):
        require(not opaque_inside(value, 4), "control flow depends on an opaque value")
        require(isinstance(value, PLAIN_TYPES) or isinstance(value, (Instance, Function, Class, Module)))
        return bool(value) if isinstance(value, PLAIN_TYPES) else True

    def iterate(self, value):
        if isinstance(value, (map, filter, zip, enumerate, reversed)) or type(value).__name__.endswith(
            ("_items", "_keys", "_values", "iterator")
        ):
            return list(value)
        require(isinstance(value, (str, bytes, list, dict, tuple, set, frozenset, range)), "unsupported iteration")
        return list(value)

    def binary(self, operator, left, right):
        if isinstance(left, Opaque) or isinstance(right, Opaque):
            return OPAQUE_VALUE
        require(type(operator) in BINARY and isinstance(left, PLAIN_TYPES) and isinstance(right, PLAIN_TYPES))
        try:
            return BINARY[type(operator)](left, right)
        except Exception as error:
            if opaque_inside(left) or opaque_inside(right):
                return OPAQUE_VALUE
            raise Unsupported(f"fixture raises {type(error).__name__}") from None

    def eval(self, node, module, scopes):
        self.steps += 1
        require(self.steps < self.limit, "evaluation does not terminate")
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.lookup(node.id, module, scopes)
        if isinstance(node, ast.Attribute):
            if (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == "super"):
                return self.super_method(node, module, scopes)
            return self.attribute(self.eval(node.value, module, scopes), node.attr)
        if isinstance(node, ast.Call):
            return self.call_node(node, module, scopes)
        if isinstance(node, ast.BinOp):
            return self.binary(node.op, self.eval(node.left, module, scopes), self.eval(node.right, module, scopes))
        if isinstance(node, ast.UnaryOp):
            value = self.eval(node.operand, module, scopes)
            if isinstance(node.op, ast.Not):
                return not self.truth(value)
            require(isinstance(node.op, ast.USub) and isinstance(value, (int, float)))
            return -value
        if isinstance(node, ast.BoolOp):
            value = None
            for operand in node.values:
                value = self.eval(operand, module, scopes)
                if self.truth(value) != isinstance(node.op, ast.And):
                    break
            return value
        if isinstance(node, ast.Compare):
            left = self.eval(node.left, module, scopes)
            for operator, comparator in zip(node.ops, node.comparators):
                right = self.eval(comparator, module, scopes)
                if isinstance(left, Opaque) or isinstance(right, Opaque):
                    return OPAQUE_VALUE
                try:
                    if not COMPARE[type(operator)](left, right):
                        return False
                except Exception as error:
                    raise Unsupported(f"fixture raises {type(error).__name__}") from None
                left = right
            return True
        if isinstance(node, ast.IfExp):
            chosen = node.body if self.truth(self.eval(node.test, module, scopes)) else node.orelse
            return self.eval(chosen, module, scopes)
        if isinstance(node, ast.Dict):
            require(all(key is not None for key in node.keys), "unsupported dictionary unpacking")
            return {
                self.eval(key, module, scopes): self.eval(value, module, scopes)
                for key, value in zip(node.keys, node.values)
            }
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            items = [self.eval(item, module, scopes) for item in node.elts]
            return {ast.List: list, ast.Tuple: tuple, ast.Set: set}[type(node)](items)
        if isinstance(node, ast.Subscript):
            owner = self.eval(node.value, module, scopes)
            if isinstance(node.slice, ast.Slice):
                bounds = [
                    None if part is None else self.eval(part, module, scopes)
                    for part in (node.slice.lower, node.slice.upper, node.slice.step)
                ]
                key = slice(*bounds)
            else:
                key = self.eval(node.slice, module, scopes)
            if isinstance(owner, Opaque):
                return OPAQUE_VALUE
            require(isinstance(owner, (str, bytes, list, tuple, dict)), "unsupported subscript")
            try:
                return owner[key]
            except Exception as error:
                raise Unsupported(f"fixture raises {type(error).__name__}") from None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.append(part.value)
                    continue
                require(part.conversion == -1 and part.format_spec is None, "unsupported format")
                parts.append(self.eval(part.value, module, scopes))
            if any(isinstance(part, Opaque) for part in parts):
                return OPAQUE_VALUE
            require(all(isinstance(part, (str, int, float, bool, bytes, type(None))) for part in parts))
            return "".join(map(str, parts))
        if isinstance(node, ast.Lambda):
            return self.define(node, module, scopes)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self.comprehension(node, module, scopes)
        raise Unsupported(f"unsupported expression {type(node).__name__}")

    def comprehension(self, node, module, scopes):
        results, local = [], {}
        inner = [local, *scopes]

        def loop(index):
            if index == len(node.generators):
                if isinstance(node, ast.DictComp):
                    results.append((self.eval(node.key, module, inner), self.eval(node.value, module, inner)))
                else:
                    results.append(self.eval(node.elt, module, inner))
                return
            generator = node.generators[index]
            require(not generator.is_async)
            for item in self.iterate(self.eval(generator.iter, module, inner)):
                self.assign(generator.target, item, module, inner)
                if all(self.truth(self.eval(test, module, inner)) for test in generator.ifs):
                    loop(index + 1)

        loop(0)
        if isinstance(node, ast.DictComp):
            return dict(results)
        return set(results) if isinstance(node, ast.SetComp) else list(results)

    def attribute(self, owner, name):
        require(not name.startswith("__") or name == "__name__", "unsupported attribute")
        if isinstance(owner, Module):
            if name not in owner.env:
                dotted = f"{owner.name}.{name}"
                require(dotted in self.trees, f"unresolved attribute {name}")
                self.project(dotted)
                owner.env[name] = self.modules[dotted]
            return owner.env[name]
        if isinstance(owner, Api):
            spec = owner.spec
            if spec is OPAQUE:
                return OPAQUE_VALUE
            if spec.kind == "ns":
                require(name in spec.members, f"unsupported library attribute {spec.path}.{name}")
                member = spec.members[name]
                if member.kind == "const":
                    return Descriptor(member.ids)
                return member.value if member.kind == "value" else Api(member)
            return OPAQUE_VALUE
        if isinstance(owner, Key):
            if name in ("sign", "verify", "exchange", "encrypt", "decrypt"):
                return Bound("key", owner)
            return Bound("same", owner) if name == "public_key" else OPAQUE_VALUE
        if isinstance(owner, (Opaque, Descriptor)):
            return OPAQUE_VALUE
        if isinstance(owner, Instance):
            if name in owner.attrs:
                return owner.attrs[name]
            found = owner.cls.find(name)
            require(found is not None, f"unresolved attribute {name}")
            return self.method(found, owner, owner.cls)
        if isinstance(owner, Class):
            found = owner.find(name)
            require(found is not None, f"unresolved attribute {name}")
            return self.method(found, None, owner)
        if isinstance(owner, Std):
            require(name in owner.members, f"unsupported library attribute {name}")
            return owner.members[name]
        if isinstance(owner, Environ):
            require(name == "get", "unsupported environment access")
            return owner.get
        require(isinstance(owner, PLAIN_TYPES) and hasattr(owner, name), f"unresolved attribute {name}")
        return getattr(owner, name)

    def method(self, found, instance, cls):
        if isinstance(found, Wrapped):
            if found.kind == "staticmethod":
                return found.function
            if found.kind == "classmethod":
                return Bound(found.function, cls)
            require(instance is not None, "property read on a class")
            return self.call(found.function, [instance], {}, None)
        if isinstance(found, Function) and instance is not None:
            return Bound(found, instance)
        return found

    # Calls.

    def super_method(self, node, module, scopes):
        """Only zero-argument super().method in an ordinary instance method."""
        call = node.value
        require(not call.args and not call.keywords and not node.attr.startswith("__"))
        require(self.lookup("super", module, scopes) is SPECIAL["super"] and self.frame)
        function, local = self.frame
        owner = function.defining_class
        require(owner and scopes[0] is local and function.node.args.args)
        require(not any(
            isinstance(part, ast.Name) and part.id == "__class__"
            or isinstance(part, ast.arg) and part.arg == "__class__"
            for part in ast.walk(function.node)
        ))
        receiver = local[function.node.args.args[0].arg]
        require(isinstance(receiver, Instance))
        chain = [receiver.cls]
        while chain[-1].bases:
            require(len(chain[-1].bases) == 1, "super requires single inheritance")
            chain.append(chain[-1].bases[0])
        require(owner in chain)
        for base in chain[chain.index(owner) + 1:]:
            if node.attr in base.attrs:
                target = base.attrs[node.attr]
                require(isinstance(target, Function) and target.defining_class is base)
                return Bound(target, receiver)
        raise Unsupported("unresolved super method")

    def call_node(self, node, module, scopes):
        self.executed.add(id(node))
        function = self.eval(node.func, module, scopes)
        args, kwargs = [], {}
        for argument in node.args:
            require(not isinstance(argument, ast.Starred), "unsupported star argument")
            args.append(self.eval(argument, module, scopes))
        for keyword in node.keywords:
            require(keyword.arg is not None, "unsupported keyword unpacking")
            kwargs[keyword.arg] = self.eval(keyword.value, module, scopes)
        return self.call(function, args, kwargs, (module.file, node))

    def call(self, function, args, kwargs, site):
        if isinstance(function, Function):
            return self.invoke(function, args, kwargs)
        if isinstance(function, Bound):
            if function.function == "same":
                return function.receiver
            if function.function == "key":
                ids = set(function.receiver.ids) | ids_of(args) | ids_of(list(kwargs.values()))
                self.emit(ids, (), site)
                return OPAQUE_VALUE
            return self.invoke(function.function, [function.receiver, *args], kwargs)
        if isinstance(function, Class):
            instance = Instance(function)
            initialise = function.find("__init__")
            if initialise is not None:
                self.invoke(initialise, [instance, *args], kwargs)
            else:
                require(not args and not kwargs, "arguments to a class without __init__")
            return instance
        if isinstance(function, Partial):
            return self.call(function.function, [*function.args, *args], {**function.kwargs, **kwargs}, site)
        if isinstance(function, Api):
            return self.library(function.spec, args, kwargs, site)
        if isinstance(function, Opaque):
            return OPAQUE_VALUE
        if isinstance(function, Special):
            return self.special(function.name, args, kwargs, site)
        require(callable(function), "call of a value that is not callable")
        require(
            function in BUILTINS.values()
            or function in PURE
            or isinstance(getattr(function, "__self__", None), PLAIN_TYPES + (Environ,)),
            "call outside the closed language",
        )
        try:
            return function(*map(self.native, args), **{key: self.native(value) for key, value in kwargs.items()})
        except Unsupported:
            raise
        except Exception as error:
            if opaque_inside(args) or opaque_inside(list(kwargs.values())):
                return OPAQUE_VALUE
            raise Unsupported(f"fixture raises {type(error).__name__}") from None

    def special(self, function, args, kwargs, site=None):
        require(not kwargs or function in ("print", "partial"), "unsupported keyword")
        if function == "error":
            return OPAQUE_VALUE
        if function == "partial":
            require(args, "partial needs a function")
            return Partial(args[0], args[1:], kwargs)
        if function == "reduce":
            require(len(args) == 3 and isinstance(args[0], Function), "reduce needs a function and initial value")
            combine, sequence, result = args
            require(isinstance(sequence, (str, bytes, range, tuple)), "unsupported reduce sequence")
            for value in sequence:
                result = self.invoke(combine, [result, value], {})
            return result
        if function == "print":
            return None
        if function == "callable":
            return isinstance(args[0], (Function, Bound, Class, Partial, Api)) or callable(args[0])
        if function in ("getattr", "hasattr"):
            require(len(args) in (2, 3) and isinstance(args[1], str), "unsupported getattr")
            try:
                value = self.attribute(args[0], args[1])
            except Unsupported:
                require(function == "hasattr" or len(args) == 3, f"unresolved attribute {args[1]}")
                return False if function == "hasattr" else args[2]
            if isinstance(args[0], Api) and function == "getattr":
                # A by-name constructor reached this way could be called unseen.
                require(
                    not (isinstance(value, Api) and value.spec.kind == "op" and value.spec.name),
                    "by-name constructor reached through getattr",
                )
                ids = ids_of(value)
                self.dynamic.update(ids)
                if site is not None and ids:
                    self.dynamic_sites.setdefault(site, set()).update(ids)
            return True if function == "hasattr" else value
        if function == "isinstance":
            require(len(args) == 2)
            if isinstance(args[1], Class):
                value = args[0]
                return isinstance(value, Instance) and (
                    value.cls is args[1] or args[1] in self.ancestors(value.cls)
                )
            require(isinstance(args[1], (type, tuple)), "unsupported isinstance")
            return isinstance(args[0], args[1])
        raise Unsupported(f"unsupported builtin {function}")

    def ancestors(self, cls):
        found = []
        for base in cls.bases:
            found += [base, *self.ancestors(base)]
        return found

    def native(self, value):
        """Let a real builtin such as sorted call back into an interpreted function."""
        if isinstance(value, (Function, Bound, Partial, Class, Api)):
            return lambda *args, **kwargs: self.call(value, list(args), kwargs, None)
        return value

    def invoke(self, function, args, kwargs):
        node = function.node
        arguments = node.args
        names = [argument.arg for argument in arguments.args]
        defaults, keyword_defaults = function.defaults
        require(len(args) <= len(names), f"too many arguments for {function.name}")
        local = dict(zip(names, args))
        for name, value in kwargs.items():
            allowed = names + [argument.arg for argument in arguments.kwonlyargs]
            require(name in allowed and name not in local, f"unexpected argument {name}")
            local[name] = value
        for name, value in zip(names[len(names) - len(defaults):], defaults):
            local.setdefault(name, value)
        for name, value in keyword_defaults.items():
            local.setdefault(name, value)
        missing = [a.arg for a in (*arguments.args, *arguments.kwonlyargs) if a.arg not in local]
        require(not missing, f"missing argument {missing} for {function.name}")
        require(len(self.stack) < 60, "recursion too deep")
        self.stack.append(function.module.file)
        previous, self.frame = self.frame, (function, local)
        try:
            if isinstance(node, ast.Lambda):
                return self.eval(node.body, function.module, [local, *function.scopes])
            self.block(node.body, function.module, [local, *function.scopes])
        except _Return as result:
            return result.value
        finally:
            self.frame = previous
            self.stack.pop()
        return None

    def library(self, spec, args, kwargs, site):
        if spec is PLAIN or spec is OPAQUE:
            return OPAQUE_VALUE
        inside = ids_of(args) | ids_of(list(kwargs.values()))
        if spec.kind == "desc":
            return Descriptor(set(spec.ids) | inside)
        require(spec.kind == "op", f"call of {spec.path} is outside the model")
        ids = set(spec.ids) | inside
        if spec.need:
            require(spec.need in kwargs, f"{spec.path} needs {spec.need}")
        if spec.name:
            position, keyword = spec.name
            given = kwargs.get(keyword, args[position] if len(args) > position else None)
            if isinstance(given, str):
                require(given in NAMES, f"algorithm name outside the model {given!r}")
                ids.add(NAMES[given])
            else:
                require(not spec.required or ids_of(given), f"{spec.path} without an algorithm")
        self.emit(ids, spec.implied, site)
        return Key(ids) if spec.key else OPAQUE_VALUE

    def emit(self, ids, implied, site):
        require(site is not None, "cryptographic call from inside a builtin")
        file, node = site
        self.events.append(Event(frozenset(ids), frozenset(implied), file, node, tuple(self.stack)))

