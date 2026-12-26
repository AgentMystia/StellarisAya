"""Checks for a preregistered four-process comparison."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from .annual import IMAGES, LOGS, capture_logs
from .paired import logs, seconds, summary
from . import series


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

    def test_log_interval_requires_consistent_prefixes(self):
        with tempfile.TemporaryDirectory() as folder:
            run = Path(folder)
            profile = run / "profile"
            (profile / "logs").mkdir(parents=True)
            for name in LOGS:
                (profile / "logs" / f"{name}.log").write_bytes(b"[00:00:01]boot\r\n")
            capture_logs(profile, run, "before")
            game = profile / "logs/game.log"
            game.write_bytes(game.read_bytes() + b"[00:00:03]play\nPerformance run took 2s\n")
            capture_logs(profile, run, "after")
            game.write_bytes(game.read_bytes() + b"[00:00:05]quit\n")
            self.assertEqual(logs(profile)["game"]["lines"], 3)
            self.assertEqual(logs(profile, interval=run)["game"]["lines"], 1)
            game.write_bytes(b"truncated\n")
            with self.assertRaisesRegex(ValueError, "append-only"):
                logs(profile, interval=run)

    def test_full_and_annual_logs_are_independent(self):
        self.rows[0]["annual_logs"] = {}
        with self.assertRaisesRegex(ValueError, "missing annual"):
            summary(self.rows)
        for row in self.rows:
            row["annual_logs"] = {"error": "same"}
        self.rows[0]["logs"] = "boot changed"
        self.rows[2]["annual_logs"]["error"] = "play changed"
        first, second = summary(self.rows)["pairs"]
        self.assertEqual(first["differences"], ["logs"])
        self.assertEqual(second["differences"], ["annual_logs"])

    def test_fixed_six_run_plan(self):
        rows = [dict(self.rows[0], id=name, image=IMAGES[version], annual_logs={})
                for version, name in series.ORDER]
        rows[2]["end"] = "diverged"
        report = series.compare(rows)
        for name in ("stock", "v9"):
            group = report["comparisons"][name]
            self.assertEqual(group["matched_pairs"], 1)
            self.assertEqual([pair["baseline"] for pair in group["pairs"]], [name+"-a", name+"-b"])
            self.assertEqual([pair["trial"] for pair in group["pairs"]], ["v20-a", "v20-b"])
            self.assertNotIn("runs", group)
        with self.assertRaises(ValueError):
            series.compare(rows[:-1])
        with self.assertRaises(ValueError):
            series.compare(rows[::-1])

    def test_archived_v18_run_order_and_strict_logs(self):
        report = json.loads(Path(__file__).with_name("v18-cloud.json").read_bytes())
        rows = report["runs"]
        self.assertEqual([r["image"] for r in rows],
                         [IMAGES[v] for v in ("stock", "v18", "v18", "stock")])
        self.assertEqual(summary(rows), report)
        self.assertEqual(report["matched_pairs"], 0)
        self.assertIsNone(report["matched_median_pct"])
        for row in rows:
            self.assertEqual(row["inputs"], rows[0]["inputs"])
            self.assertEqual(row["start"], rows[0]["start"])
            self.assertEqual(row["autosaves"], rows[0]["autosaves"])
            self.assertEqual(row["end"], row["autosaves"]["autosave_2201.01.01"])
            self.assertEqual(row["end"]["random_count"], 8845625)
            self.assertEqual(row["logs"]["error"]["lines"], 95)
