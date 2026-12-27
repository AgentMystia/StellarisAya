"""Negative controls for Band input selection, case accounting and timing order."""
from collections import Counter
from copy import deepcopy
from math import isqrt
from unittest import TestCase

from . import band_motion as motion, band_roots as roots


class Inputs(TestCase):
    def test_band(self):
        lo, hi = motion.LOWER, motion.UPPER
        self.assertEqual((lo, hi), ((2 << 32) + 1400067908, (2 << 32) + 1520367908))
        for value, kind in ((lo - 1, "fallback"), (lo, "hit"), (hi - 1, "hit"), (hi, "fallback"),
                            (2 << 32, "fallback"), ((3 << 32) - 1, "fallback"),
                            (0, "unchanged"), ((1 << 64)-1, "unchanged")):
            self.assertEqual(motion.classification(value), kind)
        for sample in (lo, hi-1):
            for high in (0, 1, 3, 4, 1 << 31, (1 << 32) - 1):
                self.assertEqual(motion.classification((high << 32) | (sample & 0xffffffff)), "unchanged")

    def test_boundary_inputs(self):
        sets = roots.edge_groups()
        self.assertEqual(tuple(sets), roots.EXTRA)
        for seq, repeats in sets.values():
            self.assertLess(len(seq) * (repeats-1), motion.TARGET)
            self.assertGreaterEqual(len(seq) * repeats, motion.TARGET)
        values = sets["squares"][0]
        self.assertEqual(len(set(values)), 4200)
        self.assertEqual((min(values), max(values)), (motion.LOWER, motion.UPPER-1))
        for n in values:
            r = isqrt(n)
            self.assertIn(n-r*r, {0, 1, r-1, r, r+1, 2*r-1, 2*r})
        v = sets["alternating"][0]
        self.assertEqual(Counter(v), Counter(sets["shuffled"][0]))
        self.assertNotEqual(v, sets["shuffled"][0])
        self.assertTrue(all(motion.classification(n) == ("fallback" if i % 2 else "hit")
                            for i, n in enumerate(v)))

    def test_temporal_path_assignment(self):
        calls = [{"route": key, "tick": i} for i, key in enumerate(("a", "bc", "other"))]
        events = [{"site": "a", "tick": 0, "n": motion.LOWER},
                  {"site": "b", "tick": 1, "n": motion.UPPER},
                  {"site": "c", "tick": 1, "n": 0}]
        result = motion.path_counts(calls, events, "test")
        self.assertEqual(result["test_all"]["calls"], {"hit": 1, "fallback/unchanged": 1, "no_root": 1})
        self.assertEqual(result["test_bc"]["visits"]["b"], {"fallback": 1})
        swapped = [events[0], events[2], events[1]]
        moved = deepcopy(events)
        moved[0]["tick"] += 1
        for invalid in (swapped, moved, events[:-1], events + events[:1]):
            with self.assertRaises(ValueError):
                motion.path_counts(calls, invalid, "test")

    def test_order(self):
        orders = motion.ORDERS
        self.assertEqual(orders[0], ("stock", "v9", "band", "ra"))
        self.assertEqual(len(orders), 8)
        for row in orders:
            self.assertEqual(set(row), set(motion.LABELS))
        for i in range(4):
            self.assertEqual(Counter(row[i] for row in orders), Counter(dict.fromkeys(motion.LABELS, 2)))
        pairs = Counter((a, b) for row in orders for a, b in zip(row, row[1:]))
        self.assertEqual(len(pairs), 12)
        self.assertEqual(set(pairs.values()), {2})
