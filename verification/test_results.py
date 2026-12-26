"""Regression checks for the distinction between time saved and simulation speed."""
import unittest
from xml.etree import ElementTree as ET

from benchmarks import simulation


class TestComparison(unittest.TestCase):
    def setUp(self):
        self.evidence = {"original": "stock", "sha256": "new", "manual_save_sha256": "same"}
        self.trials = []
        for i, (before, after) in enumerate([(60, 54), (40, 45), (90, 65)], 1):
            group = [("v8", before, simulation.V8), ("v9", after, "new")]
            if i % 2 == 0:
                group.reverse()
            for j, (version, seconds, digest) in enumerate(group, 1):
                self.trials.append({
                    "scene": "sim", "round": i, "position": j,
                    "input_sha256": "same", "image_sha256": digest, "run": f"{version}-{i}",
                    "build": version, "year_s": seconds, "end_tick": 0,
                })

    def test_ratio_and_pairs(self):
        report = simulation.summarize(self.trials, self.evidence)["year_s"]
        self.assertEqual(report["median"], {"v8": 60, "v9": 54})
        stats = report["comparison"]["v8"]
        self.assertAlmostEqual(stats["time_reduction_pct"], 10)
        self.assertAlmostEqual(stats["throughput_gain_pct"], 100/9)
        self.assertEqual((stats["faster_rounds"], stats["rounds"]), (2, 3))
        self.assertIsNone(stats["median_paired_interval_pct"])
        self.assertEqual(stats["at_least_five_pct"], 2)

    def test_order_statistics(self):
        self.assertIsNone(simulation.paired_interval(range(5)))
        self.assertEqual(simulation.paired_interval(range(6)),
                         dict(low=0, high=5, coverage=1 - 2 / 64))
        self.assertEqual(simulation.paired_interval(reversed(range(12))),
                         dict(low=2, high=9, coverage=1 - 2 * (1 + 12 + 66) / 4096))

    def test_reject_mixed_runs(self):
        for bad in [
            {"year_s": "NaN"}, {"year_s": 0}, {"input_sha256": "other"},
            {"position": 1}, {"run": "v8-1"}, {"end_tick": 6}, {"image_sha256": "stock"},
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                simulation.summarize([*self.trials[:-1], self.trials[-1] | bad], self.evidence)
        with self.assertRaises(ValueError):
            simulation.summarize(self.trials[:-1], self.evidence)

    def test_order_balance(self):
        simulation.verify_schedule(self.trials[:4])
        with self.assertRaises(ValueError):
            simulation.verify_schedule(self.trials)
        with self.assertRaises(ValueError):
            simulation.verify_schedule(self.trials[:2] + self.trials[4:])

    def test_published_input_and_action(self):
        evidence = dict(self.evidence, opening={"input_sha256": "new-campaign"},
                        reload={"candidate_reads_stock": {"input_sha256": "later"}})
        group = [dict(row, input_sha256="new-campaign", event_choices="0")
                 for row in self.trials[:4]]
        simulation.verify_series("simulation-early.tsv", group, evidence)
        with self.assertRaises(ValueError):
            simulation.verify_series("simulation-late.tsv", group, evidence)
        with self.assertRaises(ValueError):
            simulation.verify_series("simulation-play.tsv", group, evidence)
        for bad in ({"event_choices": "-1"}, {"run": ""}, {"scene": "year"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                simulation.verify_series("simulation-early.tsv", group[:-1] + [group[-1] | bad],
                                         evidence)

    def test_gains_plot_includes_losses(self):
        stats = simulation.summarize(self.trials, self.evidence)
        reports = {"simulation-early.tsv": stats, "year_v8_all_pairs": stats, "simulation-direct.tsv": stats,
                   "simulation-late.tsv": stats, "simulation-play.tsv": {"days30_s": stats["year_s"]}}
        svg = simulation.gains_chart(reports)
        plot = ET.fromstring(svg)
        dots = plot.findall(".//{*}circle")
        self.assertEqual(len(dots), 15)
        self.assertIn("-11.11%", dots[1].find("{*}title").text)
        self.assertTrue(all(259 <= float(dot.attrib["cx"]) <= 753 for dot in dots))
        self.assertIn("2310 · Direct year +11.11%", plot.find("{*}desc").text)

    def test_confirmation_pairs(self):
        from itertools import permutations
        images = {"stock": "stock", "v8": simulation.V8, "v9": "new"}

        def rows(sequence, name):
            result = []
            for i, order in enumerate(permutations(sequence), 1):
                for j, key in enumerate(order, 1):
                    record = {metric: 50 + j for metric in simulation.COLUMNS["year"]}
                    result.append(dict(record, scene="year", build=key, run=f"{name}-{i}-{key}",
                                       round=i, position=j, image_sha256=images[key],
                                       input_sha256="same", end_tick=0))
            return result

        abc = rows(["stock", "v8", "v9"], "primary")
        ab = rows(["v8", "v9"], "repeat")
        chart = simulation.year_chart(abc, simulation.summarize(abc, self.evidence))
        self.assertEqual(chart.count("<circle "), len(abc))
        self.assertIn("6 launches per build", chart)
        report = simulation.combine_pairs(abc, ab, self.evidence)["year_s"]
        self.assertEqual(report["comparison"]["v8"]["rounds"], 8)
        self.assertEqual(set(report["median"]), {"v8", "v9"})
        self.assertEqual(abc[1]["position"], 2)
        direct = [dict(row, scene="sim") for row in rows(["v8", "v9"], "direct")]
        combined = simulation.combine_pairs(abc, ab, self.evidence, direct=direct)
        self.assertEqual(list(combined), ["year_s"])
        self.assertEqual(combined["year_s"]["comparison"]["v8"]["rounds"], 10)
        self.assertEqual(abc[0]["scene"], "year")
        with self.assertRaises(ValueError):
            simulation.combine_pairs(abc, ab, self.evidence, direct=[
                dict(row, input_sha256="later") for row in direct])
        ab[-1]["run"] = abc[1]["run"]
        with self.assertRaises(ValueError):
            simulation.combine_pairs(abc, ab, self.evidence)
