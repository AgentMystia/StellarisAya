"""Independent checks for the A-only cubic estimator and prior per-site controls."""
from copy import deepcopy
import json
from math import isqrt
from unittest import TestCase

from . import band_cubic_bench as trial, band_cubic_math as math
from . import band_fallthrough_bench as flow


class Cubic(TestCase):
    def test_upper_bound_at_both_ends(self):
        active = 0
        for h in math.HIGH:
            for x in range(h << 14, (h+1) << 14):
                seed = math.estimate(x)
                hi = ((x+1) << 18) - 1
                self.assertGreaterEqual(seed, isqrt(hi))
                self.assertLessEqual(seed, x+65536)
                self.assertGreater(seed, h)
                active += 1
        self.assertEqual(active, 98304)

    def test_missing_slack(self):
        n = 16464740351
        self.assertEqual(isqrt(n), 128315)
        self.assertEqual(math.estimate(n >> 18, 0), 128314)
        self.assertGreaterEqual(math.estimate(n >> 18), isqrt(n))
        for h in (0, 2, 8, (1 << 32)-1):
            with self.assertRaises(ValueError):
                math.compare(h << 32)

    def test_proof(self):
        cert = json.loads(trial.check.MATH.read_bytes())
        counts = cert["high_words"]
        self.assertEqual(cert["covered"], 6 << 32)
        self.assertEqual(cert["intervals"], 1008697)
        self.assertEqual(sum(v["reduced"] for v in counts.values()), 13731970495)
        for value in counts.values():
            self.assertEqual(value["reduced"] + value["same"], 1 << 32)
            self.assertEqual(value["old_steps"] - value["new_steps"], value["reduced"])
        proof = json.loads(trial.PROOF.read_bytes())
        self.assertTrue(all(x["status"] == "unsat" for x in proof["paths"]["queries"].values()))
        for site in ("root_b", "root_c"):
            values = proof["samples"][site]
            self.assertEqual(values["inputs"], values["same_addresses"])

    def test_previous_trials(self):
        for role, prior in (("flow", flow.FLOW), ("first", trial.previous.first.FIRST),
                            ("adjusted", trial.previous.ADJUSTED)):
            data = json.loads((trial.HERE / f"band_{role}_roots.json").read_bytes())
            prior.summary(data)
            with self.assertRaises(ValueError):
                trial.CUBIC.summary(data)
            altered = deepcopy(data)
            altered["records"][0]["label"] = role
            with self.assertRaises(ValueError):
                prior.summary(altered)

    def test_per_site_relation(self):
        row = {}
        trial.fields(row, [1 << 32, 2 << 32, 3 << 32, 4 << 32, 8 << 32])
        self.assertEqual(row["affected"], 3)
        self.assertGreater(row["saved"], 0)
        self.assertEqual(trial.CUBIC.savings(row, "root_a")[0], row["saved"])
        for site in ("root_b", "root_c"):
            self.assertEqual(trial.CUBIC.savings(row, site), (0, 0))
