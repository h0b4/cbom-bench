"""Small Python applications: which algorithms does the project hold, and run?

Each case is a project directory with the entry point ``app.py`` at its root
and up to five more modules beside it or in packages. The workload is
``python app.py`` with no arguments and an empty environment. The projects
call ``hashlib`` and ``hmac``, PyCA ``cryptography`` and PyCryptodome.

Roles, unknowns, traits and twins are those of ``cbom_bench.apps``. The seed
chooses the application, its layout, every identifier, the structure that
carries each algorithm to its call and the look-alikes placed around it.

``verify`` never runs a fixture. It interprets a closed subset of Python with
a model of each library. ``observe`` can afterwards run the projects whose
libraries are installed and require the same answer.
"""

from ... import apps

ID = "python-apps-v1"
UNIT = "project"
EXTENSIONS = (".py",)
ENTRY = "app.py"
ROLES = apps.ROLES
VOCABULARY = apps.VOCABULARY
TITLE = "Cryptography in small Python applications"
QUESTION = (
    "Which algorithms does a multi-file Python project hold in live code, and "
    "which does its entry point run?"
)
