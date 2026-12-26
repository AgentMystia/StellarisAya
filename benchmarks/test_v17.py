"""Negative controls for the public v17 measurement table."""
import json
from statistics import median
import unittest

from . import v17


class TableTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(v17.DATA.read_text())
        self.rows = self.data["runs"]

    def test_fixed_pairs(self):
        runs = v17.validate(self.rows)
        values = {key: v17.compare(runs, *key) for key in v17.COMPARISONS}
        for key, expected in [(("st17q", "v13", "v17"), -1.123),
                              (("st21", "stock", "v17"), -16.075),
                              (("st22", "stock", "v17"), -6.943)]:
            self.assertAlmostEqual(median(values[key][0]), expected, places=3)
        self.assertGreater(values["st22", "stock", "v17"][2], 9)
        self.assertAlmostEqual(v17.ui_results(self.data["ui"])["v17"], 66.393, places=3)

    def test_missing_duplicate_or_reordered_run(self):
        for bad in (self.rows[:-1], self.rows + self.rows[-1:], self.rows[::-1],
                    self.rows[:-1] + self.rows[-2:-1]):
            with self.assertRaises(ValueError):
                v17.validate(bad)

    def test_mismatch_cannot_silently_select_another_pair(self):
        for field in (*v17.OBSERVATIONS, "final_count", "save", "mode", "image", "seconds"):
            rows = [dict(r) for r in self.rows]
            target = next(r for r in rows if r["id"] == "st21c2")
            target[field] = {"seconds": 0, "final_count": 50475419}.get(field, "0" * 64)
            with self.subTest(field=field), self.assertRaises(ValueError):
                v17.compare(v17.validate(rows), "st21", "stock", "v17")

    def test_selection_size(self):
        self.data["ui"][0]["selected_count"] -= 1
        with self.assertRaises(ValueError):
            v17.ui_results(self.data["ui"])
