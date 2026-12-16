"""Python applications with computed choices and closely matched twins."""

from ... import apps

ID = "python-apps-hard-v1"
UNIT = "project"
EXTENSIONS = (".py",)
ENTRY = "app.py"
ROLES = apps.ROLES
VOCABULARY = apps.VOCABULARY
TITLE = "Hard Python applications"
QUESTION = (
    "Which algorithms are present in the project and which does app.py invoke "
    "after computing its configuration and dispatching its handlers?"
)
PROJECTS = 1000
