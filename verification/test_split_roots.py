"""Boundaries and regression inputs for the split-width root hypotheses."""
from collections import Counter
import json
from math import isqrt
from random import Random
import unittest

from benchmarks import compact_roots as bench, piecewise_roots as trial, split_roots as experiment
from . import bridge_roots as h, mutation_refinement_roots as roots, piecewise_roots as prior
from . import split_roots as check, split_seed as model
from .root_flow import LOOPS


class SplitTests(unittest.TestCase):
    def test_supports(self):
        p = model.P
        self.assertEqual(p*p-roots.SIGN, 145474192)
        self.assertEqual(roots.SIGN-p*(p-1), 2891526308)
        self.assertEqual(model.SWITCH >> 32, p//2)
        self.assertEqual(model.seed(roots.SIGN-1), p-1)
        self.assertEqual(model.seed((p-1)**2), p-1)
        self.assertEqual(model.seed((p-1)**2-1), p-1)
        self.assertEqual(model.seed(1 << 62), 1 << 31)
        self.assertEqual(model.seed((1 << 62)-1), (1 << 31)-1)
        # Rounding down the top coefficient fails at this exact square.
        n = (p-1)**2
        self.assertEqual((n*(p-1) >> 64)+p//2, isqrt(n)-1)

    def test_tiny_registers(self):
        for n in range(2, 8):
            r = (n >> 2)+1
            s = (3*n+24) >> 3
            self.assertEqual((r, s, s >> 1), roots.terminal(n))
            for site in LOOPS:
                self.assertEqual(model.divisions(site, n), (0, int(site != "root_a")))
            self.assertEqual(model.instructions("root_a", n), 15)
            self.assertEqual(h.instructions("root_a", n), 20)

    def test_costs(self):
        rng = Random(bench.SEED)
        values = sorted(check.samples())+[rng.getrandbits(64) for _ in range(512)]
        for n in values:
            if not 2 <= n < roots.SIGN:
                self.assertEqual(model.seed(n), h.seed(n))
                continue
            self.assertTrue(isqrt(n) <= model.seed(n) <= h.seed(n))
            for site in LOOPS:
                self.assertLessEqual(sum(model.divisions(site, n)), sum(h.divisions(n)))
                for role in ("v9", "stock"):
                    limit = prior.instruction_count(n, role)+int(site == "root_c")
                    self.assertLessEqual(model.instructions(site, n), limit)

    def test_held_inputs(self):
        rows = trial.datasets([])
        totals = {}
        for name in ("sum33", "signed_max", "last_square", "below32", "above32"):
            seq, _ = rows[name]
            histogram = Counter(sum(model.divisions("root_a", n)) for n in seq)
            totals[name] = sum(k*v for k, v in histogram.items())
            if name == "last_square":
                self.assertEqual(histogram, {1:64, 2:64})
        self.assertEqual(totals, dict(sum33=128, signed_max=128, last_square=192,
                                      below32=128, above32=512))

    def test_proof_and_order(self):
        proof = json.loads(experiment.PROOF.read_bytes())
        self.assertEqual(proof["candidate"], experiment.IMAGES["split"])
        self.assertEqual(len(proof["controls"]), 30)
        self.assertEqual(proof["frames"]["signal_positions"], 741)
        self.assertEqual(proof["faults"]["records_per_image"], 342)
        for site in LOOPS:
            self.assertEqual(proof["vectors"][site]["inputs"], 3213)
            self.assertEqual(proof["vectors"][site]["exceptions"], 57)
            self.assertEqual(proof["registers"]["negative"][site]["status"], "sat")
            for side, count in (("stock", 4), ("final", 8)):
                entries = proof["registers"][side][site]["checks"]
                self.assertEqual(len(entries), count)
                self.assertEqual({q["status"] for q in entries.values()}, {"unsat"})
        labels, orders = experiment.LABELS, experiment.ORDERS
        for row in orders:
            self.assertCountEqual(row, labels)
        for column in zip(*orders, strict=True):
            self.assertCountEqual(column, labels*2)
        for i in range(0, 8, 2):
            self.assertEqual(orders[i], orders[i+1][::-1])
        pairs = Counter((a, b) for row in orders for a, b in zip(row, row[1:]))
        self.assertEqual(pairs, {(a, b):2 for a in labels for b in labels if a != b})
        self.assertEqual(len(experiment.PREVIOUS & trial.OLD_KEYS), 13)
        self.assertTrue(experiment.base())

    def test_measurements(self):
        data = json.loads((experiment.HERE/"split_roots.json").read_bytes())
        result = experiment.summary(data)
        self.assertEqual(sum(len(rec["ns"]) for rec in data["records"]), 2592)
        for ref, expected in (("stock", (56, 0, 25)), ("v9", (39, 2, 40)), ("bridge", (26, 9, 46))):
            totals = Counter(pairs["split", ref]["direction"] for _, pairs in result.values())
            self.assertEqual(tuple(totals[k] for k in ("faster", "slower", "mixed")), expected)
        bad = {k for k, (_, pairs) in result.items() if pairs["split", "v9"]["direction"] == "slower"}
        self.assertEqual(bad, {"root_a/long", "root_b/long"})
        self.assertEqual(Counter(result[k][1]["split", "v9"]["direction"] for k in experiment.PREVIOUS),
                         dict(faster=16, mixed=2, slower=2))
        self.assertTrue(all(result[k][1]["bridge", "v9"]["direction"] == "slower"
                            for k in experiment.PREVIOUS))
        self.assertFalse(any(min(pairs["split", "stock"]["changes"]) > 0 for _, pairs in result.values()))
        data["cases"]["fixed_3"]["divisions"]["split"]["root_a"][1] = 256
        with self.assertRaisesRegex(ValueError, "modified dataset"):
            experiment.summary(data)
