"""Render the same digest through two libraries and retain each call as a control."""

import hashlib

from . import ID, VOCABULARY

HASHLIB = "import hashlib\n"
PYCA = "from cryptography.hazmat.primitives import hashes\n"


def comment(body):
    return "".join("# " + line for line in body.splitlines(keepends=True)) + "result = None\n"


def build(seed):
    built = {}
    for name in VOCABULARY:
        direct = f'result = hashlib.{name}(b"abc").hexdigest()\n'
        by_name = f'result = hashlib.new("{name}", b"abc").hexdigest()\n'
        pyca = (
            f"digest = hashes.Hash(hashes.{name.upper()}())\n"
            'digest.update(b"abc")\n'
            "result = digest.finalize().hex()\n"
        )
        forms = {
            "hashlib_call": (HASHLIB + direct, [name]),
            "hashlib_new": (HASHLIB + by_name, [name]),
            "pyca_call": (PYCA + pyca, [name]),
            "hashlib_comment": (HASHLIB + comment(direct), []),
            "pyca_comment": (PYCA + comment(pyca), []),
        }
        for form, (source, uses) in forms.items():
            key = hashlib.sha256(f"{ID}/{seed}/{name}/{form}".encode()).hexdigest()
            built[key[:16] + ".py"] = (
                source.encode(),
                {"group": name, "form": form, "uses": uses},
            )
    return built
