import ast
import unittest
from importlib import import_module
from pathlib import Path

from cbom_bench import SUITES, suites


class Registry(unittest.TestCase):
    def test_every_suite_declares_its_contract(self):
        self.assertEqual(len(set(SUITES)), len(SUITES))
        for suite in suites.PACKAGES:
            package = suites.load(suite)
            self.assertEqual(package.ID, suite)
            self.assertTrue(package.ROLES and package.VOCABULARY)
            self.assertTrue(package.TITLE and package.QUESTION)
            self.assertTrue(callable(suites.part(suite, "generate").build))
            verifier = suites.part(suite, "verify")
            self.assertTrue(callable(verifier.inspect) and callable(verifier.pairs))
        self.assertIsNone(suites.load("python-hash-v1"))

    def test_verifiers_never_import_generators(self):
        files = [Path(import_module("cbom_bench.verify").__file__)]
        files += [
            Path(suites.part(suite, "verify").__file__) for suite in suites.PACKAGES
        ]
        for file in files:
            for node in ast.walk(ast.parse(file.read_text())):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""] + [alias.name for alias in node.names]
                for name in names:
                    self.assertNotIn("generate", name, file)


if __name__ == "__main__":
    unittest.main()
