"""Public checks of the compact square-root observations."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from . import compact_roots as bench


class CompactRootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((bench.HERE/"compact_roots_report.json").read_text())

    def test_order_and_coverage(self):
        order = self.data["order"]
        self.assertEqual(len(order), 8)
        for row, reverse in zip(order[::2], order[1::2]):
            self.assertEqual(reverse, row[::-1])
        for column in zip(*order):
            self.assertEqual(Counter(column), {name: 2 for name in bench.HASH})
        result = bench.summarize(self.data)
        self.assertEqual(len(result), 63)
        self.assertEqual(Counter(row["stock"]["direction"] for row in result.values()),
                         dict(faster=27, mixed=23, slower=13))
        for site in bench.SITES:
            for key in ("fixed_6", "fixed_7", "threshold", "unsigned_max"):
                self.assertEqual(result[site+"/"+key]["stock"]["direction"], "slower")
            self.assertEqual(result[site+"/norm"]["stock"]["direction"], "faster")
            self.assertGreater(result[site+"/norm"]["v21b"]["median"], 0)

    def test_small_and_fault(self):
        self.assertEqual([bench.calculate(n, "v22p")[1] for n in range(8)],
                         [0, 0, 1, 1, 1, 1, 2, 2])
        for version in bench.HASH:
            self.assertIsNone(bench.calculate(bench.MASK, version)[0])
            self.assertEqual(bench.calculate(bench.MASK-2, version)[0], bench.MASK)
        self.assertEqual(self.data["cases"]["unsigned_max"]["excluded"], 28)
        self.assertEqual(self.data["faults_per_image"], 84)

    def test_reject_missing_pair_or_wrong_width(self):
        broken = deepcopy(self.data)
        broken["ns"]["root_b/norm"]["v22p"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete process pairs"):
            bench.summarize(broken)
        broken = deepcopy(self.data)
        broken["cases"]["fixed_6"]["divisions"]["stock"].reverse()
        with self.assertRaisesRegex(ValueError, "division counts"):
            bench.summarize(broken)
