"""Archive-only cross checks. No ELF input, replay or native timing required."""
from contextlib import redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from . import band_summary as reports


class TestComparison(unittest.TestCase):
    def test_different_thresholds(self):
        by_role = {"a": [500]*7 + [625], "b": [400]*8}
        parent = reports.pair(by_role, "a", "b", False)
        root = reports.pair(by_role, "a", "b", True)
        self.assertEqual((parent["pct"], parent["direction"]), (25, "slower"))
        self.assertEqual((root["limit"], root["slower"], root["direction"]), (25, 8, "mixed"))
        by_role["a"][-1] = 624
        self.assertEqual(reports.pair(by_role, "a", "b", True)["direction"], "slower")
        by_role["a"][-1] = 400
        tied = reports.pair(by_role, "a", "b", False)
        self.assertEqual((tied["slower"], tied["faster"], tied["direction"]), (7, 0, "mixed"))
        by_role["a"].pop()
        with self.assertRaisesRegex(ValueError, "round count"):
            reports.pair(by_role, "a", "b", True)

    def test_previous_groups_are_a_prefix(self):
        rows = json.loads(reports.source("ra", "roots").read_bytes())["cases"]
        with self.assertRaisesRegex(ValueError, "lost or reordered"):
            reports.check_cases(rows, dict(reversed(list(rows.items()))))
        for field in reports.INPUT_KEYS:
            bad = rows | {"norm": rows["norm"] | {field: None}}
            with self.assertRaisesRegex(ValueError, "different workload"):
                reports.check_cases(rows, bad)

    def test_bind_clocks_as_well_as_work(self):
        with patch.dict(reports.RECEIPTS, ra="0"*64):
            with self.assertRaisesRegex(ValueError, "different archived times"):
                reports.collect("ra")

    def test_recompute_independent_controls(self):
        result = reports.collect()
        self.assertEqual(tuple(result), reports.NAMES)
        counts = dict(ra=81, band=138, direct=138, flow=162, first=198, adjusted=222, cubic=246, exact3=282)
        for name, trials in result.items():
            self.assertEqual([len(r["groups"]) for r in trials.values()], [9, 4, counts[name]])
            for receipt in trials.values():
                for row in receipt["groups"].values():
                    self.assertEqual(len(row["registered"]), 3)
                    self.assertEqual(set(row["control"]), {"stock", "v9"})
                    if name == "ra":
                        for label in row["control"]:
                            self.assertEqual(row["registered"][label], row["control"][label])
        for name, target in (("first", 28.6410), ("adjusted", 27.9506)):
            row = result[name]["roots"]["groups"]["root_a/high_3"]
            self.assertAlmostEqual(row["control"]["v9"]["pct"], target, places=4)
            self.assertEqual(row["control"]["v9"]["direction"], "slower")
            self.assertEqual(row["registered"]["ra"]["direction"], "faster")
        out = StringIO()
        with redirect_stdout(out):
            reports.display(result, "control", warnings=True)
        self.assertIn("band roots ra/stock root_c/fixed_2 +12.6089% 0W/8L mixed", out.getvalue())
        self.assertIn("adjusted roots ra/v9 root_a/high_3 +27.9506% 0W/8L slower", out.getvalue())


if __name__ == "__main__":
    unittest.main()
