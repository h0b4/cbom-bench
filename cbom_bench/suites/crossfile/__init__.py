"""Which file invokes an algorithm when the call sits in another file?

Each case is one project directory. A caller ``app.py`` imports a function
from a provider module beside it. Every file is scored for two roles.

``uses``: executing this module on its own, with the sibling modules in its
directory importable, invokes the algorithm. A call that happens inside a
function imported from a sibling module counts for the module that makes the
call at module level (the caller). A module that only defines a function and
never calls it at module level uses nothing.

``provides``: the file defines a function whose body calls the algorithm's
``hashlib`` constructor. Whether any program reaches that function is not
asserted by this role.

Whether a provider's function is reachable from some entry point is not
scored. The verifier decides only the import each caller states, so the suite
has no role for any other relationship.

Every file has a group and a form. The caller carries the form of its project,
such as ``from_import``. The module it imports carries that form with
``.provider`` and a sibling it does not import carries it with ``.decoy``.
The group is the algorithm the project starts from. A ``swapped_provider``
caller uses the other algorithm and keeps the group of the pair it completes.
"""

ID = "python-hash-crossfile-v1"
ROLES = ("uses", "provides")
VOCABULARY = ("sha256", "sha384", "sha512")
TITLE = "Hash calls across files"
QUESTION = "Can a tool follow an import to the file that makes the call?"
