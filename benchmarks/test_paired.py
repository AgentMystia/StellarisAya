"""Checks for a preregistered four-process comparison."""
from copy import deepcopy
import unittest

from .paired import seconds, summary


class Paired(unittest.TestCase):
    def setUp(self):
        self.rows = [
            dict(id=i, image=label, seconds=elapsed, inputs={"save": "same"},
                 start="start", end="end", autosaves={"july": "mid"}, logs="same")
            for i, (label, elapsed) in enumerate(zip("ABBA", (20, 15, 24, 30)))
        ]

    def test_fixed_pairing(self):
        report = summary(self.rows)
        self.assertEqual(report["matched_pairs"], 2)
        self.assertAlmostEqual(report["matched_median_pct"], -22.5)
        self.assertEqual(report["matched_median_pct"], report["all_median_pct"])
        self.assertEqual(report["baseline"]["range_pct"], 40)
        self.assertEqual(report["trial"]["slowest_seconds"], 24)

    def test_mismatched_pair_keeps_its_control(self):
        for field in ("start", "end", "autosaves", "logs", "inputs"):
            rows = deepcopy(self.rows)
            rows[2][field] = "different"
            report = summary(rows)
            self.assertEqual(report["matched_pairs"], 1)
            self.assertIsNone(report["matched_median_pct"])
            self.assertEqual(report["pairs"][1]["differences"], [field])
            self.assertEqual(report["all_pairs"], 1 if field == "inputs" else 2)
            self.assertEqual(report["trial"] is None, field == "inputs")
            self.assertEqual(len(report["runs"]), 4)

    def test_incomplete_or_reused_control(self):
        with self.assertRaises(ValueError):
            summary(self.rows[:3])
        self.rows[-1] = self.rows[0]
        with self.assertRaises(ValueError):
            summary(self.rows)

    def test_time_units(self):
        self.assertEqual(seconds(b"[gamestate.cpp:2990]: Performance run took 710.095s"), 710.095)
        self.assertEqual(seconds(b"Performance run took 63500 ms"), 63.5)
        self.assertEqual(seconds(b"Performance run took 63.5 seconds"), 63.5)
        for line in (b"one_year", b"Performance run took 0 s", b"Performance run took 2 minutes"):
            with self.assertRaises(ValueError):
                seconds(line)
