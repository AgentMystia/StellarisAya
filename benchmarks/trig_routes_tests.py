"""Tests requiring only the numeric constructors and the archived five-site observations."""
from itertools import product
import json
from pathlib import Path
from random import Random
from unittest import TestCase

from . import trig_routes as routes


class MotionArguments(TestCase):
    def test_two_periods(self):
        for x in (-314200, -1, 0, 1, 314200):
            self.assertEqual(routes.normalize_d(x), x)
        for x in (314201, 628319, 628400, 9876543, (1 << 63)-1):
            self.assertEqual(routes.normalize_d(x), -routes.normalize_d(-x))
            self.assertEqual((x-routes.normalize_d(x)) % 628400, 0)
            self.assertLessEqual(abs(routes.normalize_d(x)), 314200)
        self.assertEqual(routes.d_argument(0), routes.d_argument(628400))
        self.assertNotEqual(routes.d_argument(0), routes.d_argument(628319))

    def test_coordinates(self):
        rng = Random(27144646)
        nums = [0, 1, 2, 3, 4, 5, 21, routes.LIMIT, routes.LIMIT+1]
        nums.extend(rng.randrange(routes.LIMIT+1) for _ in range(4096))
        for n in nums:
            if routes.e_allowed(n):
                x, y = routes.e_xy(n)
                self.assertEqual((x*x+y*y) % (1 << 64), n)
            else:
                with self.assertRaisesRegex(ValueError, "unreachable"):
                    routes.e_xy(n)
        self.assertEqual(routes.e_count(), 50000006)

    def test_low_bits(self):
        for k in range(4, 10):
            mask = (1 << k)-1
            squares = {v*v & mask for v in range(1 << k)}
            sums = {(x+y) & mask for x, y in product(squares, repeat=2)}
            # Below 2^(k-1), the odd part always has at least two bits
            # available in the reduced congruence.
            for v in range(1 << (k-1)):
                self.assertEqual(v in sums, routes.e_allowed(v))

    def test_archived_visits(self):
        report = json.loads(Path(__file__).with_name("trig_routes_proof.json").read_bytes())
        records = report["groups"]
        live = [records["tick"+str(tick)] for tick in (31, 1801, 3451)]
        self.assertEqual([q["visits"] for q in live], [{"ea": 250, "bc": 6}, {"ea": 246, "bc": 10},
                                                       {"ea": 245, "bc": 11}])
        self.assertEqual(sum(q["costs"]["stock"]["e"]["zero"] for q in live), 741)
        self.assertEqual(records["legacy"]["visits"], {"d": 47, "ea": 35, "bc": 430})
        self.assertEqual(records["legacy"]["costs"]["stock"]["d"]["wide"], 940)
        self.assertEqual(records["synthetic_e"]["costs"]["stock"]["e"]["narrow"], 1083)
        for q in records.values():
            for key in ("d", "e"):
                self.assertEqual(q["costs"]["stock"][key], q["costs"]["v25ra"][key])
