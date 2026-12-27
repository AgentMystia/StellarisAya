"""Verify the integer partition, rare witnesses, and cost relation in stored plans."""
from copy import deepcopy
import json
from math import isqrt
from unittest import TestCase

from . import band_adjust as math, band_adjusted_bench as bench
from . import band_adjusted_check as check


class CorrectedSeed(TestCase):
    def test_partition(self):
        result = math.certificate()
        self.assertEqual(result, json.loads(check.MATH.read_text()))
        self.assertEqual(result["covered"], 1 << 32)
        self.assertEqual(result["fewer"], result["division_savings"])
        self.assertEqual(result["fewer"], 22531027)
        for transition, first in result["first_witnesses"].items():
            a, b, stop = math.compare(first)
            self.assertEqual(f"{a}_to_{b}", transition)
            self.assertLess(first, stop)
            self.assertEqual(math.compare(stop-1)[:2], (a, b))
        for n in (math.START-1, math.END):
            with self.assertRaises(ValueError):
                math.compare(n)

    def test_early_adjustment(self):
        n = (isqrt(math.THRESHOLD)-1)**2
        self.assertEqual(math.seed(n), isqrt(n))
        wrong = math.path(n, math.seed(n)-1, n+1)[0][0]
        self.assertNotEqual(wrong, isqrt(n))
        self.assertEqual(math.compare(math.THRESHOLD)[:2], (2, 1))

    def test_ranks(self):
        self.assertEqual(bench.uniform_ranks([(4, 7), (10, 11)]), [4, 5, 6, 10])
        self.assertEqual(bench.uniform_ranks([(0, 1024), (4096, 5120)]),
                         list(range(0, 1024, 2)) + list(range(4096, 5120, 2)))
        row = {"size": 1, "corrected": 1, "saved": 2}
        with self.assertRaises(ValueError):
            bench.check_fields("two_to_one", row)

    def test_old_controls(self):
        for mode, previous in (("flow", bench.first.flow.FLOW), ("first", bench.first.FIRST)):
            data = json.loads((bench.HERE / f"band_{mode}_roots.json").read_text())
            previous.summary(data)
            damaged = deepcopy(data["setup"])
            damaged["cases"]["norm"]["divisions"][mode][0] += 1
            with self.assertRaises(ValueError):
                previous.validate(damaged)
