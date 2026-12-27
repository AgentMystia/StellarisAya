"""Verify G's signed cuts, small inputs and retained slow observations."""
from collections import Counter
import json
from random import Random
import unittest

from benchmarks import compact_roots as bench, guarded_roots as trial
from . import guarded_seed, mutation_refinement_roots as roots, piecewise_roots as previous
from . import split_roots as split
from .root_flow import LOOPS


class GuardedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(trial.PROOF.read_bytes())

    def test_signed(self):
        self.assertEqual(self.data["candidate"], trial.IMAGES["guarded"])
        self.assertEqual(len(self.data["controls"]), 33)
        self.assertEqual(self.data["frames"]["signal_positions"], 930)
        self.assertEqual(self.data["faults"]["records_per_image"], 342)
        for site in LOOPS:
            for side, count in (("stock",4), ("final",9)):
                checks = self.data["registers"][side][site]["checks"]
                self.assertEqual(count, len(checks))
                self.assertEqual({v["status"] for v in checks.values()}, {"unsat"})
            self.assertEqual(self.data["registers"]["negative"][site]["status"], "sat")
            self.assertEqual(self.data["signed"][site]["sums"],
                {"positive":8668, "one":32, "zero":16, "even negative":97, "odd negative":92})
            self.assertEqual(self.data["controls"][site+"/zero retry"]["changed"], ["eflags"])
            self.assertEqual(self.data["controls"][site+"/fault flags"]["changed"], ["eflags"])
            self.assertEqual(self.data["vectors"][site], dict(inputs=3213, exceptions=57,
                             fewer_than_v9=1099, maximum_positive_seen=5))
            lengths = self.data["registers"]["final"][site]["paths"]["signed"]["lengths"]
            self.assertLessEqual(max(lengths["hot_retry"]), 11)
            self.assertLessEqual(max(lengths["cold_retry"]), 15)
            self.assertLessEqual(max(lengths["hot_exit"]), 7)
            self.assertLessEqual(max(lengths["cold_exit"]), 9)

    def test_division_cost(self):
        rng = Random(bench.SEED)
        for n in sorted(split.samples())+[rng.getrandbits(64) for _ in range(512)]:
            if n < 2 or n >= roots.SIGN:
                continue
            for site in LOOPS:
                self.assertLessEqual(sum(guarded_seed.divisions(site,n)),
                                     sum(guarded_seed.old.divisions(site,n)))
                for role in ("stock","v9"):
                    cost = previous.instruction_count(n,role)+int(site == "root_c")
                    self.assertLessEqual(guarded_seed.instructions(site,n), cost)
        for k,v in (("threshold",[240,0]), ("small_mixed",[0,0]), ("norm",[1247,0]),
                    ("long",[143,1486]), ("last_square",[0,192]), ("sum33",[0,128])):
            self.assertEqual(self.data["cases"][k]["divisions"], {s:v for s in LOOPS})

    def test_records(self):
        data = json.loads((trial.HERE/"guarded_roots.json").read_bytes())
        rows = trial.summary(data)
        self.assertEqual(sum(len(r["ns"]) for r in data["records"]), 2592)
        for ref, expected in (("stock",(44,0,37)), ("v9",(33,0,48)), ("inline",(3,2,76))):
            pairs = {k:p["guarded",ref] for k,(_,p) in rows.items()}
            c = Counter(p["direction"] for p in pairs.values())
            self.assertEqual(expected, (c["faster"], c["slower"], c["mixed"]))
            if ref != "inline":
                self.assertFalse(any(min(p["changes"]) > 0 for p in pairs.values()))
        self.assertEqual({k for k,(_,p) in rows.items() if p["guarded","inline"]["direction"] == "slower"},
                         {"root_a/mixed_bands", "root_b/mixed_bands"})
        # Preserve the observed four slow forward rounds and four much
        # faster reverse rounds, even though the overall label is mixed.
        c = rows["root_c/threshold"][1]["guarded","stock"]
        self.assertEqual(c["direction"], "mixed")
        self.assertTrue(min(c["changes"][::2]) > 60 and max(c["changes"][1::2]) < -50)
        data["cases"]["threshold"]["divisions"]["guarded"]["root_b"][0] += 1
        with self.assertRaisesRegex(ValueError, "modified dataset"):
            trial.summary(data)

    def test_counterbalanced_orders(self):
        labels = trial.LABELS
        orders = trial.ORDERS
        for i, row in enumerate(orders):
            self.assertCountEqual(row, labels)
            if i % 2:
                self.assertEqual(row, orders[i-1][::-1])
        for col in zip(*orders, strict=True):
            self.assertCountEqual(col, labels*2)
        pairs = Counter((a,b) for row in orders for a,b in zip(row,row[1:]))
        self.assertEqual(pairs, {(a,b):2 for a in labels for b in labels if a != b})
