"""Small CommonJS applications using the synchronous Node crypto API.

The workload runs index.js without arguments on Node 18 or later, with
--openssl-legacy-provider for DES and RC4 and -r for the trace collector.
Generated keys are ephemeral. Neither the path taken nor the application's
result depends on their bytes. Negative answers cover only this dialect,
API table and entry point.
"""

from ... import apps

ID = "javascript-apps-v1"
UNIT = "project"
EXTENSIONS = (".js",)
ROLES = apps.ROLES
VOCABULARY = apps.VOCABULARY
TITLE = "Cryptography in Node.js applications"
QUESTION = "Which algorithms does the application contain and which does its entry point invoke?"
ENTRY = "index.js"
