"""Render the cross-file projects with a statement of intent for each file."""

import hashlib

from . import ID, VOCABULARY


def provider(function, name):
    return (
        f"import hashlib\ndef {function}(data):\n"
        f"    return hashlib.{name}(data).hexdigest()\n"
    )


def build(seed):
    built = {}
    for index, a in enumerate(VOCABULARY):
        # One set of names per group, so a pair differs only in its one change.
        names = hashlib.sha256(f"{ID}/{seed}/{a}".encode()).hexdigest()
        module, decoy = "m_" + names[:8], "m_" + names[8:16]
        function, alias = "f_" + names[16:24], "g_" + names[24:32]
        b = VOCABULARY[(index + 1 + int(names[32], 16) % 2) % 3]
        bind = f"from {module} import {function}\n"
        call = f'result = {function}(b"abc")\n'
        callers = {
            "from_import": (bind + call, [a]),
            "module_import": (
                f'import {module}\nresult = {module}.{function}(b"abc")\n',
                [a],
            ),
            "alias_import": (
                f'from {module} import {function} as {alias}\nresult = {alias}(b"abc")\n',
                [a],
            ),
            "removed": (bind + "result = None\n", []),
            "decoy_provider": (bind + call, [a]),
            "swapped_provider": (f"from {decoy} import {function}\n" + call, [b]),
        }
        for form, (caller, uses) in callers.items():
            key = hashlib.sha256(f"{ID}/{seed}/{a}/{form}".encode()).hexdigest()
            # The module the caller imports is its provider. The other is a decoy.
            first, second = ".provider", ".decoy"
            if form == "swapped_provider":
                first, second = second, first
            files = {
                "app": (caller, form, uses, []),
                module: (provider(function, a), form + first, [], [a]),
            }
            if form in ("decoy_provider", "swapped_provider"):
                files[decoy] = (provider(function, b), form + second, [], [b])
            for name, (source, label, used, provided) in files.items():
                built[f"{key[:16]}/{name}.py"] = (
                    source.encode(),
                    {"group": a, "form": label, "uses": used, "provides": provided},
                )
    return built
