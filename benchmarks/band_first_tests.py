"""Check the input classes, archive protections and the two proof interfaces."""
from copy import deepcopy
import json
from math import isqrt
from pathlib import Path
from unittest import TestCase

from . import band_first_bench as first, band_first_check as checker
from . import band_fallthrough_bench as prior
from . import band_motion as common


class First(TestCase):
    def test_multiplication_and_transition_bounds(self):
        limits = checker.ranges()
        for high in range(1, 8):
            for low in (0, 1, (1 << 32)-2, (1 << 32)-1):
                n = (high << 32) + low
                estimate = 50000 + ((n*checker.TANGENT) >> 45) if high == 2 else (n >> 18) + 65536
                r = isqrt(n)
                self.assertLessEqual(limits["min_divisor"], r)
                self.assertLessEqual(r, estimate)
                self.assertLessEqual(estimate, limits["max_divisor"])
                while True:
                    self.assertGreater(estimate, high)
                    quotient = n // estimate
                    self.assertLessEqual(quotient, limits["max_quotient"])
                    next_value = (estimate + quotient) // 2
                    if next_value >= estimate:
                        self.assertEqual(estimate, r)
                        break
                    self.assertGreaterEqual(next_value, r)
                    estimate = next_value

    def test_registered_proof(self):
        proof = json.loads(first.PROOF.read_bytes())
        self.assertEqual(proof["arithmetic"], checker.ranges())
        self.assertEqual(proof["native"]["calls"], 5032770)
        self.assertEqual(len(proof["controls"]), 9)
        for name, path in proof["paths"].items():
            self.assertEqual(len(path["queries"]), 6)
            self.assertTrue(all(q["status"] == "unsat" for q in path["queries"].values()))
            self.assertGreater(proof["samples"][name]["retried"], 0)
        for control in proof["controls"].values():
            self.assertTrue(all(q["status"] == "sat" for q in control["solver"].values()))
            self.assertNotEqual(*control["operands"])

    def test_controls_still_replay(self):
        for cohort in ("live", "legacy", "roots"):
            saved = json.loads((Path(__file__).parent / f"band_flow_{cohort}.json").read_bytes())
            self.assertEqual(len(prior.summary(saved)), {"live": 9, "legacy": 4, "roots": 162}[cohort])
            invalid = deepcopy(saved)
            invalid["records"][1], invalid["records"][0] = invalid["records"][0], invalid["records"][1]
            with self.assertRaises(ValueError):
                prior.summary(invalid)
            with self.assertRaises(ValueError):
                first.FIRST.summary(saved)

    def test_width_and_label(self):
        row = {"size": 3}
        first.fields(row, [1 << 32, 2 << 32, 8 << 32])
        self.assertEqual(row["other_high"]["1"], 1)
        self.assertEqual(row["hot_first"] + row["hot_retry"], 1)
        self.assertEqual(row["old_power"], 1)
        with self.assertRaises(ValueError):
            first.check_fields("high_1", row)
        self.assertEqual(first.FIRST.orders[0], ("stock", "v9", "first", "ra"))
        self.assertEqual(prior.ORDERS[0], ("stock", "v9", "flow", "ra"))
        self.assertEqual(common.ORDERS[0], ("stock", "v9", "band", "ra"))
