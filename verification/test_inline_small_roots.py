"""Check former tail reachability, the two signed cuts and the F cost bound."""
from collections import Counter
import json
from random import Random
import unittest

from benchmarks import compact_roots as bench, inline_small_roots as experiment
from . import inline_small_seed as model, mutation_refinement_roots as roots
from . import piecewise_roots as previous, split_roots as split
from .root_flow import LOOPS


class InlineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(experiment.PROOF.read_bytes())

    def test_tail_and_signed_cut(self):
        checks = self.data["predecessors"]
        for site, tail, expected in (("root_b", 0x1c2bbb1, 0x1c2bb7d), ("root_c", 0x1c2ccad, 0x1c2cc7d)):
            for old in ("H", "S"):
                self.assertEqual(checks[old]["paths"][site]["live_tail"], [])
                self.assertEqual(checks[old]["paths"][site]["edges"], {})
            current = checks["F"]["paths"][site]
            self.assertEqual(current["live_tail"], [hex(tail), hex(tail+3)])
            self.assertEqual(current["edges"], {hex(tail):[hex(expected)]})
            controls = self.data["small"][site]["mutations"]
            self.assertEqual(controls, {"first R10":["r10"], "JNS polarity":["rdx", "eflags"]})
        for site in LOOPS:
            for n in range(8):
                observed = self.data["small"][site]["observed"][str(n)]
                self.assertEqual(observed["divisions"], int(n >= 6))
                self.assertEqual(model.divisions(site,n), (0, int(n >= 6)))
                self.assertFalse(observed["fault"])
            for side, qty in (("stock", 4), ("final", 8)):
                entries = self.data["registers"][side][site]["checks"]
                self.assertEqual(len(entries), qty)
                self.assertEqual({v["status"] for v in entries.values()}, {"unsat"})
            self.assertEqual(self.data["registers"]["negative"][site]["status"], "sat")
            self.assertEqual(self.data["vectors"][site],
                             dict(inputs=3213, exceptions=57, fewer_than_v9=1095, maximum_positive_seen=5))
        self.assertEqual(self.data["frames"]["signal_positions"], 759)
        self.assertEqual(self.data["faults"]["records_per_image"], 342)
        self.assertEqual(len(self.data["controls"]), 30)

    def test_cost(self):
        rng = Random(bench.SEED)
        for n in sorted(split.samples())+[rng.getrandbits(64) for _ in range(512)]:
            if 2 <= n < roots.SIGN:
                self.assertLessEqual(model.seed(n), model.split.seed(n))
                for site in LOOPS:
                    for label in ("stock", "v9"):
                        limit = previous.instruction_count(n, label)+int(site == "root_c")
                        self.assertLessEqual(model.instructions(site,n), limit)
        for name, expected in (("small_mixed", [0,64]), ("long", [249,1380]), ("norm", [1247,0])):
            divs = self.data["cases"][name]["divisions"]
            self.assertEqual(divs, {site:expected for site in LOOPS})

    def test_plan(self):
        labels, orders = experiment.LABELS, experiment.ORDERS
        for i, row in enumerate(orders):
            self.assertCountEqual(row, labels)
            if i % 2:
                self.assertEqual(row, orders[i-1][::-1])
        for col in zip(*orders, strict=True):
            self.assertCountEqual(col, labels*2)
        pairs = Counter((a,b) for row in orders for a,b in zip(row,row[1:]))
        self.assertEqual(pairs, {(a,b):2 for a in labels for b in labels if a != b})

    def test_registered_run(self):
        data = json.loads((experiment.HERE/"inline_small_roots.json").read_bytes())
        results = experiment.summary(data)
        self.assertEqual(sum(len(row["ns"]) for row in data["records"]), 2592)
        for ref, expected in (("stock", (47, 0, 34)), ("v9", (28, 1, 52)), ("split", (5, 3, 73))):
            totals = Counter(pairs["inline", ref]["direction"] for _, pairs in results.values())
            self.assertEqual(tuple(totals[k] for k in ("faster", "slower", "mixed")), expected)
        self.assertEqual({k for k, (_, p) in results.items() if min(p["inline","stock"]["changes"]) > 0},
                         {"root_a/small_mixed", "root_c/small_mixed"})
        self.assertEqual({k for k, (_, p) in results.items() if p["inline","v9"]["direction"] == "slower"},
                         {"root_b/threshold"})
        data["records"][0]["label"] = "inline"
        with self.assertRaisesRegex(ValueError, "process or task order"):
            experiment.summary(data)
