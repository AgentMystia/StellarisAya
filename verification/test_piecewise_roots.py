"""Arithmetic, cost and trial design checks without running a game or clock."""
from collections import Counter
import json
from math import isqrt
from random import Random
import unittest

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import piecewise
from . import linear_roots, mutation_refinement_roots as roots
from . import piecewise_roots as check, piecewise_seed as model


class PiecewiseTests(unittest.TestCase):
    def test_bit_and_interval_proofs(self):
        certificate = model.proof()
        self.assertEqual(certificate["intervals"], dict(seed=59, divide=59, near=59))
        self.assertEqual(certificate["positive_limit"], 6)
        self.assertEqual(Counter(certificate["solver"].values()), dict(unsat=6, sat=2))
        self.assertEqual(certificate["solver"]["32-bit sum is insufficient"], "sat")
        self.assertEqual(certificate["solver"]["discard high word"], "sat")

    def test_boundaries_and_unrestricted_words(self):
        rng = Random(bench.SEED)
        values = check.samples()+[rng.getrandbits(64) for _ in range(512)]
        for n in values:
            for mode in piecewise.MODES:
                y = model.seed(n, mode)
                result, count = check.calculate(n, mode)
                expected, old = bench.calculate(n, "stock")
                self.assertEqual(expected, result)
                self.assertLessEqual(count, min(old, trial.linear_count(n), bench.calculate(n, "v9")[1]))
                if 2 <= n < roots.SIGN:
                    self.assertTrue(isqrt(n) <= y <= linear_roots.seed(n))
                    self.assertLess(y, 1 << 32)
                    self.assertLessEqual(count, 6)
                    if mode != "seed":
                        inst = check.instruction_count(n, mode)
                        self.assertLess(inst, check.instruction_count(n, "v9"))
                        self.assertLessEqual(inst, check.instruction_count(n, "stock"))
                elif n >= roots.SIGN:
                    self.assertEqual((y, count), (n >> 1, old))

    def test_small_values_and_cost(self):
        for n in range(2, 32):
            r = isqrt(n)
            self.assertEqual(check.calculate(n, "seed"), (r, 1))
            for mode in ("divide", "near"):
                self.assertEqual(check.calculate(n, mode), (r, int(n >= 8)))
                self.assertEqual(check.instruction_count(n, mode), 20 if n < 8 else 27)
        for mode in piecewise.MODES:
            self.assertEqual(model.seed(100000**2, mode), 100000)
            self.assertEqual(model.seed((1 << 34)-1, mode), 131071)
            self.assertEqual(model.seed(1 << 34, mode), 131072)
        self.assertEqual(model.seed(1 << 32, "near"), 65536)
        self.assertEqual(model.seed(1 << 32, "divide"), 81920)

    def test_balanced_process_plan(self):
        labels, orders = trial.LABELS, trial.ORDERS
        for row in orders:
            self.assertCountEqual(row, labels)
        for col in zip(*orders, strict=True):
            self.assertCountEqual(col, labels)
        for i in range(0, 6, 2):
            self.assertEqual(orders[i], orders[i+1][::-1])
        pairs = Counter((a, b) for row in orders for a, b in zip(row, row[1:]))
        self.assertEqual(pairs, {(a, b): 1 for a in labels for b in labels if a != b})
        self.assertEqual(len(trial.datasets([])), 27)
        self.assertEqual(len(trial.OLD_KEYS), 17)
        self.assertTrue(trial.historical_controls())

    def test_saved_observations(self):
        data = json.loads((trial.HERE/"piecewise_roots.json").read_bytes())
        self.assertEqual((data["distinct"], data["faults"], data["contexts"]["records_per_image"]),
                         (2960, 171, 342))
        results = trial.summary(data)
        for label, counts in zip(trial.LABELS[2:], ((58, 0), (30, 1), (36, 5), (22, 6)), strict=True):
            seen = Counter(pairs[label, "stock"]["direction"] for _, pairs in results.values())
            self.assertEqual((seen["faster"], seen["slower"]), counts)
        for label, positions in zip(piecewise.MODES, (366, 507, 483), strict=True):
            fde = data["checks"][label]["frames"]
            self.assertEqual((fde["index_entries"], fde["signal_positions"]), (147572, positions))
        self.assertEqual(Counter(results[k][1]["linear", "v9"]["direction"] for k in trial.OLD_KEYS),
                         dict(slower=17))
        self.assertEqual(Counter(results[k][1]["divide", "v9"]["direction"] for k in trial.OLD_KEYS),
                         dict(faster=3, mixed=14))
        data["records"][0]["label"] = "near"
        with self.assertRaises(ValueError):
            trial.summary(data)
