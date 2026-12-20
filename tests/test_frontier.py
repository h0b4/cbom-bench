"""The cheapest scanner level with the best, on a small frozen campaign."""

import json
import tempfile
import unittest
from pathlib import Path

from cbom_bench import campaign
from cbom_bench.frontier import frontier, sign_test, text
from cbom_bench.suites import pyrepo

KEYWORDS = {"name": "keywords", "label": "Keyword baseline", "adapter": "cbom_bench.baseline"}
CODE = {"name": "keywords-code", "label": "Identifiers only", "adapter": "scanners.keywords_code_only"}


class Frontier(unittest.TestCase):
    def test_sign_test(self):
        self.assertEqual(sign_test(0, 0), 1.0)
        self.assertEqual(sign_test(1, 0), 1.0)
        self.assertEqual(sign_test(5, 0), 0.0625)
        self.assertEqual(sign_test(6, 0), 0.03125)
        self.assertEqual(sign_test(0, 6), sign_test(6, 0))
        self.assertAlmostEqual(sign_test(8, 2), 0.109375)
        self.assertEqual(sign_test(3, 3), 1.0)

    def campaign(self, root, *scanners, limit):
        suite = {"id": pyrepo.ID, "seed": 42, "limit": limit}
        campaign.init(root, {"repeats": 1, "suites": [suite], "scanners": list(scanners)})
        for scanner in scanners:
            self.assertEqual(campaign.run_cell(root, pyrepo.ID, scanner["name"], 1), "completed")
        return root

    def test_scanners_meet_on_the_repositories_both_completed(self):
        with tempfile.TemporaryDirectory() as tmp:
            small = self.campaign(Path(tmp) / "small", KEYWORDS, limit=4)
            large = self.campaign(Path(tmp) / "large", CODE, limit=8)
            result = frontier([small, large], pyrepo.ID)
            table = result["roles"]["present"]
            self.assertEqual(set(result["roles"]), {"present"})
            self.assertEqual(table["repositories"], 4)
            rows = {row["scanner"]: row for row in table["scanners"]}
            self.assertEqual(set(rows), {"keywords", "keywords-code"})
            score = json.loads((campaign.place(small, pyrepo.ID, "keywords", 1) / "score.json").read_text())
            wrong = {failure["path"].partition("/")[0] for failure in score["roles"]["present"]["failures"]}
            self.assertEqual(rows["keywords"]["right"], 4 - len(wrong))
            best = rows[table["best"]]
            self.assertEqual((best["only_best"], best["only_this"], best["level"]), (0, 0, True))
            for row in rows.values():
                self.assertEqual(row["right"] - row["only_this"], best["right"] - row["only_best"])
                self.assertIsNone(row["cost_usd"])
                self.assertGreaterEqual(row["seconds"], 0)
            # Nobody reported a cost, and no cost is not a cost of zero.
            self.assertIsNone(table["cheapest"])
            self.assertIn(table["fastest"], rows)
            self.assertIn("no scanner reported a cost", text(result))


if __name__ == "__main__":
    unittest.main()
